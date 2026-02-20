using System.Net.Http.Json;
using System.Text.Json;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Infrastructure.Configuration;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// Exchanges Gatekeeper access tokens for cloud-native IAM credentials.
/// Supports AWS STS AssumeRoleWithWebIdentity, Azure AD OBO, and GCP workload identity federation.
/// </summary>
public sealed class CloudIamTokenExchangeService : ICloudIamTokenExchangeService
{
    private readonly GatekeeperDbContext _db;
    private readonly ITokenService _tokenService;
    private readonly IEventPublisher _eventPublisher;
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly CloudIamOptions _options;
    private readonly ILogger<CloudIamTokenExchangeService> _logger;

    public CloudIamTokenExchangeService(
        GatekeeperDbContext db,
        ITokenService tokenService,
        IEventPublisher eventPublisher,
        IHttpClientFactory httpClientFactory,
        IOptions<CloudIamOptions> options,
        ILogger<CloudIamTokenExchangeService> logger)
    {
        _db = db;
        _tokenService = tokenService;
        _eventPublisher = eventPublisher;
        _httpClientFactory = httpClientFactory;
        _options = options.Value;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<CloudIamExchangeResult> ExchangeAsync(
        CloudIamExchangeRequest request,
        Guid clientId,
        Guid tenantId,
        CancellationToken ct)
    {
        if (!_options.Enabled)
            return new CloudIamExchangeResult(false, Error: "cloud_iam_disabled",
                ErrorDescription: "Cloud IAM token exchange is not enabled.");

        // Parse and validate provider
        if (!Enum.TryParse<CloudProvider>(request.Provider, true, out var provider))
            return new CloudIamExchangeResult(false, Error: "invalid_provider",
                ErrorDescription: $"Unsupported cloud provider: {request.Provider}. Supported: aws, azure, gcp.");

        // Validate subject token
        var validation = await _tokenService.ValidateAccessTokenAsync(request.SubjectToken, ct);
        if (!validation.IsValid)
            return new CloudIamExchangeResult(false, Error: "invalid_token",
                ErrorDescription: "The subject token is invalid or expired.");

        // Look up trust relationship
        var trust = await _db.Set<CloudIamTrustRelationship>()
            .FirstOrDefaultAsync(t => t.TenantId == tenantId
                && t.ClientId == clientId
                && t.Provider == provider
                && t.IsActive, ct);

        if (trust is null)
            return new CloudIamExchangeResult(false, Error: "no_trust_relationship",
                ErrorDescription: $"No active trust relationship found for provider {request.Provider}.");

        try
        {
            var result = provider switch
            {
                CloudProvider.Aws => await ExchangeAwsAsync(trust, request, ct),
                CloudProvider.Azure => await ExchangeAzureAsync(trust, request, ct),
                CloudProvider.Gcp => await ExchangeGcpAsync(trust, request, ct),
                _ => new CloudIamExchangeResult(false, Error: "unsupported_provider")
            };

            await _eventPublisher.PublishAsync(new DomainEvent(
                Guid.NewGuid(), EventType.CloudIamTokenExchanged, tenantId,
                ActorType.Client, clientId.ToString(), "CloudIamExchange", provider.ToString(),
                DateTimeOffset.UtcNow, null,
                new Dictionary<string, object>
                {
                    ["provider"] = provider.ToString(),
                    ["success"] = result.Success,
                    ["targetIdentifier"] = trust.TargetIdentifier
                }), ct);

            return result;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Cloud IAM exchange failed for provider {Provider}", provider);

            await _eventPublisher.PublishAsync(new DomainEvent(
                Guid.NewGuid(), EventType.CloudIamTokenExchanged, tenantId,
                ActorType.Client, clientId.ToString(), "CloudIamExchange", provider.ToString(),
                DateTimeOffset.UtcNow, null,
                new Dictionary<string, object>
                {
                    ["provider"] = provider.ToString(),
                    ["success"] = false,
                    ["error"] = ex.Message
                }), ct);

            return new CloudIamExchangeResult(false, Error: "exchange_failed",
                ErrorDescription: "Cloud IAM token exchange failed. Check server logs for details.");
        }
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<CloudIamTrustRelationship>> GetTrustRelationshipsAsync(
        Guid clientId, Guid tenantId, CancellationToken ct)
    {
        return await _db.Set<CloudIamTrustRelationship>()
            .Where(t => t.ClientId == clientId && t.TenantId == tenantId)
            .OrderBy(t => t.Provider)
            .ToListAsync(ct);
    }

    /// <inheritdoc />
    public async Task<CloudIamTrustRelationship> CreateTrustRelationshipAsync(
        CloudIamTrustRelationship trust, CancellationToken ct)
    {
        trust.Id = Guid.NewGuid();
        trust.CreatedAt = DateTimeOffset.UtcNow;
        _db.Set<CloudIamTrustRelationship>().Add(trust);
        await _db.SaveChangesAsync(ct);
        return trust;
    }

    /// <inheritdoc />
    public async Task<CloudIamTrustRelationship?> UpdateTrustRelationshipAsync(
        CloudIamTrustRelationship trust, CancellationToken ct)
    {
        var existing = await _db.Set<CloudIamTrustRelationship>()
            .FirstOrDefaultAsync(t => t.Id == trust.Id && t.TenantId == trust.TenantId, ct);
        if (existing is null) return null;

        existing.TargetIdentifier = trust.TargetIdentifier;
        existing.ProviderConfig = trust.ProviderConfig;
        existing.Region = trust.Region;
        existing.RequestedScopes = trust.RequestedScopes;
        existing.IsActive = trust.IsActive;
        existing.UpdatedAt = DateTimeOffset.UtcNow;
        await _db.SaveChangesAsync(ct);
        return existing;
    }

    /// <inheritdoc />
    public async Task<bool> DeleteTrustRelationshipAsync(Guid id, Guid tenantId, CancellationToken ct)
    {
        var existing = await _db.Set<CloudIamTrustRelationship>()
            .FirstOrDefaultAsync(t => t.Id == id && t.TenantId == tenantId, ct);
        if (existing is null) return false;

        _db.Set<CloudIamTrustRelationship>().Remove(existing);
        await _db.SaveChangesAsync(ct);
        return true;
    }

    // ── AWS STS AssumeRoleWithWebIdentity ─────────────────────

    private async Task<CloudIamExchangeResult> ExchangeAwsAsync(
        CloudIamTrustRelationship trust,
        CloudIamExchangeRequest request,
        CancellationToken ct)
    {
        var client = _httpClientFactory.CreateClient("CloudIam");
        var stsEndpoint = _options.AwsStsEndpoint ?? $"https://sts.{trust.Region ?? "us-east-1"}.amazonaws.com";
        var duration = request.DurationSeconds ?? _options.AwsDefaultDurationSeconds;
        var sessionName = request.SessionName ?? $"gatekeeper-{Guid.NewGuid():N}"[..32];

        var parameters = new Dictionary<string, string>
        {
            ["Action"] = "AssumeRoleWithWebIdentity",
            ["Version"] = "2011-06-15",
            ["RoleArn"] = request.RoleArn ?? trust.TargetIdentifier,
            ["RoleSessionName"] = sessionName,
            ["WebIdentityToken"] = request.SubjectToken,
            ["DurationSeconds"] = duration.ToString()
        };

        if (!string.IsNullOrEmpty(trust.ProviderConfig))
            parameters["ExternalId"] = trust.ProviderConfig;

        var response = await client.PostAsync(stsEndpoint,
            new FormUrlEncodedContent(parameters), ct);

        if (!response.IsSuccessStatusCode)
        {
            var errorBody = await response.Content.ReadAsStringAsync(ct);
            _logger.LogWarning("AWS STS call failed: {StatusCode} {Body}",
                response.StatusCode, errorBody);
            return new CloudIamExchangeResult(false, Provider: "aws",
                Error: "aws_sts_error",
                ErrorDescription: $"AWS STS returned {response.StatusCode}.");
        }

        // Parse XML response from STS
        var body = await response.Content.ReadAsStringAsync(ct);
        var accessKeyId = ExtractXmlValue(body, "AccessKeyId");
        var secretKey = ExtractXmlValue(body, "SecretAccessKey");
        var sessionToken = ExtractXmlValue(body, "SessionToken");
        var expiration = ExtractXmlValue(body, "Expiration");

        return new CloudIamExchangeResult(true,
            Provider: "aws",
            AccessKeyId: accessKeyId,
            SecretAccessKey: secretKey,
            SessionToken: sessionToken,
            Expiration: DateTimeOffset.TryParse(expiration, out var exp) ? exp : null);
    }

    // ── Azure AD On-Behalf-Of Flow ───────────────────────────

    private async Task<CloudIamExchangeResult> ExchangeAzureAsync(
        CloudIamTrustRelationship trust,
        CloudIamExchangeRequest request,
        CancellationToken ct)
    {
        var client = _httpClientFactory.CreateClient("CloudIam");
        var tenantIdStr = trust.ProviderConfig ?? "common";
        var tokenEndpoint = $"{_options.AzureAuthority}/{tenantIdStr}/oauth2/v2.0/token";

        var parameters = new Dictionary<string, string>
        {
            ["grant_type"] = "urn:ietf:params:oauth:grant-type:jwt-bearer",
            ["assertion"] = request.SubjectToken,
            ["client_id"] = trust.TargetIdentifier,
            ["scope"] = trust.RequestedScopes ?? "https://graph.microsoft.com/.default",
            ["requested_token_use"] = "on_behalf_of"
        };

        var response = await client.PostAsync(tokenEndpoint,
            new FormUrlEncodedContent(parameters), ct);

        if (!response.IsSuccessStatusCode)
        {
            var errorBody = await response.Content.ReadAsStringAsync(ct);
            _logger.LogWarning("Azure AD OBO call failed: {StatusCode} {Body}",
                response.StatusCode, errorBody);
            return new CloudIamExchangeResult(false, Provider: "azure",
                Error: "azure_ad_error",
                ErrorDescription: $"Azure AD returned {response.StatusCode}.");
        }

        using var json = await JsonDocument.ParseAsync(
            await response.Content.ReadAsStreamAsync(ct), cancellationToken: ct);
        var root = json.RootElement;

        var accessToken = root.GetProperty("access_token").GetString();
        var expiresIn = root.TryGetProperty("expires_in", out var ei) ? ei.GetInt32() : 3600;

        return new CloudIamExchangeResult(true,
            Provider: "azure",
            SessionToken: accessToken,
            Expiration: DateTimeOffset.UtcNow.AddSeconds(expiresIn));
    }

    // ── GCP Workload Identity Federation ──────────────────────

    private async Task<CloudIamExchangeResult> ExchangeGcpAsync(
        CloudIamTrustRelationship trust,
        CloudIamExchangeRequest request,
        CancellationToken ct)
    {
        var client = _httpClientFactory.CreateClient("CloudIam");

        var payload = new
        {
            grant_type = "urn:ietf:params:oauth:grant-type:token-exchange",
            subject_token_type = "urn:ietf:params:oauth:token-type:jwt",
            requested_token_type = "urn:ietf:params:oauth:token-type:access_token",
            audience = trust.TargetIdentifier,
            scope = trust.RequestedScopes ?? "https://www.googleapis.com/auth/cloud-platform",
            subject_token = request.SubjectToken
        };

        var response = await client.PostAsJsonAsync(_options.GcpTokenEndpoint, payload, ct);

        if (!response.IsSuccessStatusCode)
        {
            var errorBody = await response.Content.ReadAsStringAsync(ct);
            _logger.LogWarning("GCP STS call failed: {StatusCode} {Body}",
                response.StatusCode, errorBody);
            return new CloudIamExchangeResult(false, Provider: "gcp",
                Error: "gcp_sts_error",
                ErrorDescription: $"GCP STS returned {response.StatusCode}.");
        }

        using var json = await JsonDocument.ParseAsync(
            await response.Content.ReadAsStreamAsync(ct), cancellationToken: ct);
        var root = json.RootElement;

        var accessToken = root.GetProperty("access_token").GetString();
        var expiresIn = root.TryGetProperty("expires_in", out var ei) ? ei.GetInt32() : 3600;

        return new CloudIamExchangeResult(true,
            Provider: "gcp",
            SessionToken: accessToken,
            Expiration: DateTimeOffset.UtcNow.AddSeconds(expiresIn));
    }

    private static string? ExtractXmlValue(string xml, string elementName)
    {
        var start = xml.IndexOf($"<{elementName}>", StringComparison.Ordinal);
        if (start < 0) return null;
        start += elementName.Length + 2;
        var end = xml.IndexOf($"</{elementName}>", start, StringComparison.Ordinal);
        return end < 0 ? null : xml[start..end];
    }
}
