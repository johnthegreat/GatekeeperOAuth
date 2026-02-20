using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;
using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Gatekeeper.Infrastructure.Federation;

/// <summary>
/// Generic OIDC external identity provider adapter.
/// Supports auto-discovery via .well-known/openid-configuration,
/// or manual endpoint configuration when discovery is unavailable.
/// </summary>
public sealed class OidcExternalIdpAdapter : IExternalIdpAdapter
{
    private readonly HttpClient _httpClient;
    private readonly IEnumerable<IClaimMapper> _claimMappers;
    private readonly ILogger<OidcExternalIdpAdapter> _logger;

    public string ProtocolType => "oidc";

    public OidcExternalIdpAdapter(
        HttpClient httpClient,
        IEnumerable<IClaimMapper> claimMappers,
        ILogger<OidcExternalIdpAdapter> logger)
    {
        _httpClient = httpClient;
        _claimMappers = claimMappers;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<string> GetAuthorizationUrlAsync(
        IdentityProvider provider,
        string state,
        string redirectUri,
        CancellationToken ct)
    {
        OidcProviderConfig config = ParseConfiguration(provider.Configuration);
        OidcEndpoints endpoints = await ResolveEndpointsAsync(config, ct);

        var queryParams = new Dictionary<string, string>
        {
            ["response_type"] = "code",
            ["client_id"] = config.ClientId,
            ["redirect_uri"] = redirectUri,
            ["state"] = state,
            ["scope"] = config.Scopes ?? "openid profile email"
        };

        string separator = endpoints.AuthorizationEndpoint.Contains('?') ? "&" : "?";
        string query = string.Join("&", queryParams.Select(kvp =>
            $"{Uri.EscapeDataString(kvp.Key)}={Uri.EscapeDataString(kvp.Value)}"));

        string url = $"{endpoints.AuthorizationEndpoint}{separator}{query}";

        _logger.LogDebug("Built authorization URL for provider {Provider}", provider.Name);
        return url;
    }

    /// <inheritdoc />
    public async Task<ExternalAuthResult> HandleCallbackAsync(
        IdentityProvider provider,
        IDictionary<string, string> parameters,
        CancellationToken ct)
    {
        // Check for IdP-side errors
        if (parameters.TryGetValue("error", out string? error))
        {
            string errorDesc = parameters.TryGetValue("error_description", out string? desc)
                ? desc : error;
            _logger.LogWarning("Provider {Provider} returned error: {Error}", provider.Name, errorDesc);
            return new ExternalAuthResult(false, string.Empty, Error: errorDesc, ProviderName: provider.Name);
        }

        if (!parameters.TryGetValue("code", out string? code) || string.IsNullOrEmpty(code))
            return new ExternalAuthResult(false, string.Empty,
                Error: "Missing authorization code", ProviderName: provider.Name);

        OidcProviderConfig config = ParseConfiguration(provider.Configuration);
        OidcEndpoints endpoints = await ResolveEndpointsAsync(config, ct);

        // ── Exchange authorization code for tokens ──────────────────
        string redirectUri = parameters.TryGetValue("redirect_uri", out string? ruri) ? ruri : string.Empty;

        var tokenRequestBody = new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["code"] = code,
            ["redirect_uri"] = redirectUri,
            ["client_id"] = config.ClientId,
            ["client_secret"] = config.ClientSecret
        };

        using var tokenRequest = new FormUrlEncodedContent(tokenRequestBody);
        HttpResponseMessage tokenResponse = await _httpClient.PostAsync(
            endpoints.TokenEndpoint, tokenRequest, ct);

        if (!tokenResponse.IsSuccessStatusCode)
        {
            string body = await tokenResponse.Content.ReadAsStringAsync(ct);
            _logger.LogWarning(
                "Token exchange failed for provider {Provider}: {StatusCode} {Body}",
                provider.Name, (int)tokenResponse.StatusCode, body);
            return new ExternalAuthResult(false, string.Empty,
                Error: "Token exchange failed", ProviderName: provider.Name);
        }

        using JsonDocument tokenDoc = await JsonDocument.ParseAsync(
            await tokenResponse.Content.ReadAsStreamAsync(ct), cancellationToken: ct);

        string? idToken = tokenDoc.RootElement.TryGetProperty("id_token", out JsonElement idTokenEl)
            ? idTokenEl.GetString() : null;

        if (string.IsNullOrEmpty(idToken))
        {
            return new ExternalAuthResult(false, string.Empty,
                Error: "No id_token in token response", ProviderName: provider.Name);
        }

        // ── Validate id_token ───────────────────────────────────────
        IList<SecurityKey> jwksKeys = await FetchJwksAsync(endpoints.JwksUri, ct);

        var handler = new JsonWebTokenHandler();
        var validationParams = new TokenValidationParameters
        {
            ValidIssuer = config.Issuer ?? config.Authority,
            ValidateIssuer = true,
            ValidAudience = config.ClientId,
            ValidateAudience = true,
            ValidateLifetime = true,
            IssuerSigningKeys = jwksKeys,
            ClockSkew = TimeSpan.FromMinutes(5)
        };

        Microsoft.IdentityModel.Tokens.TokenValidationResult validationResult =
            await handler.ValidateTokenAsync(idToken, validationParams);

        if (!validationResult.IsValid)
        {
            _logger.LogWarning(
                "id_token validation failed for provider {Provider}: {Error}",
                provider.Name, validationResult.Exception?.Message);
            return new ExternalAuthResult(false, string.Empty,
                Error: "id_token validation failed", ProviderName: provider.Name);
        }

        // ── Map claims ──────────────────────────────────────────────
        var rawClaims = new Dictionary<string, object>(validationResult.Claims);

        IClaimMapper? mapper = _claimMappers.FirstOrDefault(m =>
                string.Equals(m.ProviderName, provider.Name, StringComparison.OrdinalIgnoreCase))
            ?? _claimMappers.FirstOrDefault(m =>
                string.Equals(m.ProviderName, "default", StringComparison.OrdinalIgnoreCase));

        MappedClaims mapped;
        if (mapper is not null)
        {
            mapped = mapper.MapClaims(rawClaims);
            _logger.LogDebug("Used claim mapper {Mapper} for provider {Provider}",
                mapper.ProviderName, provider.Name);
        }
        else
        {
            // Inline fallback if no mappers registered at all
            string sub = rawClaims.TryGetValue("sub", out object? subObj)
                ? subObj?.ToString() ?? string.Empty : string.Empty;
            string? email = rawClaims.TryGetValue("email", out object? emailObj)
                ? emailObj?.ToString() : null;
            string? name = rawClaims.TryGetValue("name", out object? nameObj)
                ? nameObj?.ToString() : null;
            mapped = new MappedClaims(sub, email, name);
        }

        // Convert raw claims to string dictionary for ExternalAuthResult
        var claimsDict = rawClaims.ToDictionary(
            kvp => kvp.Key,
            kvp => kvp.Value?.ToString() ?? string.Empty);

        _logger.LogInformation(
            "Successfully authenticated subject {Subject} via provider {Provider}",
            mapped.Subject, provider.Name);

        return new ExternalAuthResult(
            Success: true,
            Subject: mapped.Subject,
            Email: mapped.Email,
            DisplayName: mapped.Name,
            Claims: claimsDict,
            ProviderName: provider.Name);
    }

    // ── Configuration parsing ───────────────────────────────────────

    private static OidcProviderConfig ParseConfiguration(string json)
    {
        return JsonSerializer.Deserialize<OidcProviderConfig>(json)
            ?? throw new InvalidOperationException("Failed to parse OIDC provider configuration.");
    }

    // ── Endpoint resolution ─────────────────────────────────────────

    private async Task<OidcEndpoints> ResolveEndpointsAsync(
        OidcProviderConfig config, CancellationToken ct)
    {
        // If manual endpoints are provided, use them directly
        if (!string.IsNullOrEmpty(config.AuthorizationEndpoint)
            && !string.IsNullOrEmpty(config.TokenEndpoint)
            && !string.IsNullOrEmpty(config.JwksUri))
        {
            return new OidcEndpoints(
                config.AuthorizationEndpoint,
                config.TokenEndpoint,
                config.JwksUri,
                config.UserinfoEndpoint);
        }

        // Auto-discovery
        return await FetchDiscoveryAsync(config.Authority, ct);
    }

    private async Task<OidcEndpoints> FetchDiscoveryAsync(
        string authority, CancellationToken ct)
    {
        string discoveryUrl = authority.TrimEnd('/') + "/.well-known/openid-configuration";

        HttpResponseMessage response = await _httpClient.GetAsync(discoveryUrl, ct);
        response.EnsureSuccessStatusCode();

        using JsonDocument doc = await JsonDocument.ParseAsync(
            await response.Content.ReadAsStreamAsync(ct), cancellationToken: ct);

        JsonElement root = doc.RootElement;

        string authorizationEndpoint = root.GetProperty("authorization_endpoint").GetString()
            ?? throw new InvalidOperationException("Discovery missing authorization_endpoint");
        string tokenEndpoint = root.GetProperty("token_endpoint").GetString()
            ?? throw new InvalidOperationException("Discovery missing token_endpoint");
        string jwksUri = root.GetProperty("jwks_uri").GetString()
            ?? throw new InvalidOperationException("Discovery missing jwks_uri");
        string? userinfoEndpoint = root.TryGetProperty("userinfo_endpoint", out JsonElement ui)
            ? ui.GetString() : null;

        return new OidcEndpoints(authorizationEndpoint, tokenEndpoint, jwksUri, userinfoEndpoint);
    }

    private async Task<IList<SecurityKey>> FetchJwksAsync(
        string jwksUri, CancellationToken ct)
    {
        HttpResponseMessage response = await _httpClient.GetAsync(jwksUri, ct);
        response.EnsureSuccessStatusCode();

        string jwksJson = await response.Content.ReadAsStringAsync(ct);
        var jwks = new JsonWebKeySet(jwksJson);

        return jwks.GetSigningKeys();
    }
}

// ── Internal configuration models ───────────────────────────────────

/// <summary>
/// Strongly-typed model for the IdentityProvider.Configuration JSON blob
/// when ProviderType is OIDC.
/// </summary>
internal sealed class OidcProviderConfig
{
    /// <summary>OIDC authority / issuer base URL.</summary>
    [JsonPropertyName("authority")]
    public string Authority { get; set; } = string.Empty;

    /// <summary>OAuth client_id registered with the external IdP.</summary>
    [JsonPropertyName("client_id")]
    public string ClientId { get; set; } = string.Empty;

    /// <summary>OAuth client_secret registered with the external IdP.</summary>
    [JsonPropertyName("client_secret")]
    public string ClientSecret { get; set; } = string.Empty;

    /// <summary>Space-delimited scopes to request. Defaults to "openid profile email".</summary>
    [JsonPropertyName("scopes")]
    public string? Scopes { get; set; }

    /// <summary>
    /// Override the expected issuer claim in id_token validation.
    /// Defaults to the authority if not set.
    /// </summary>
    [JsonPropertyName("issuer")]
    public string? Issuer { get; set; }

    // ── Manual endpoint overrides (skip discovery if all provided) ───

    /// <summary>Manual override for authorization endpoint.</summary>
    [JsonPropertyName("authorization_endpoint")]
    public string? AuthorizationEndpoint { get; set; }

    /// <summary>Manual override for token endpoint.</summary>
    [JsonPropertyName("token_endpoint")]
    public string? TokenEndpoint { get; set; }

    /// <summary>Manual override for JWKS URI.</summary>
    [JsonPropertyName("jwks_uri")]
    public string? JwksUri { get; set; }

    /// <summary>Manual override for userinfo endpoint.</summary>
    [JsonPropertyName("userinfo_endpoint")]
    public string? UserinfoEndpoint { get; set; }
}

/// <summary>
/// Resolved OIDC endpoints (from discovery or manual config).
/// </summary>
internal sealed record OidcEndpoints(
    string AuthorizationEndpoint,
    string TokenEndpoint,
    string JwksUri,
    string? UserinfoEndpoint);
