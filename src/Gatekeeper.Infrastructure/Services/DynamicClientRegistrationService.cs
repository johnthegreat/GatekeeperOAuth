using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// Dynamic Client Registration service per RFC 7591 and RFC 7592.
/// </summary>
public sealed class DynamicClientRegistrationService : IDynamicClientRegistrationService
{
    private readonly GatekeeperDbContext _db;
    private readonly IClientService _clientService;
    private readonly IPasswordHasher _passwordHasher;
    private readonly IEventPublisher _eventPublisher;
    private readonly ITenantProvider _tenantProvider;
    private readonly DcrServiceOptions _options;
    private readonly ILogger<DynamicClientRegistrationService> _logger;

    public DynamicClientRegistrationService(
        GatekeeperDbContext db,
        IClientService clientService,
        IPasswordHasher passwordHasher,
        IEventPublisher eventPublisher,
        ITenantProvider tenantProvider,
        DcrServiceOptions options,
        ILogger<DynamicClientRegistrationService> logger)
    {
        _db = db;
        _clientService = clientService;
        _passwordHasher = passwordHasher;
        _eventPublisher = eventPublisher;
        _tenantProvider = tenantProvider;
        _options = options;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<DcrRegistrationResponse> RegisterAsync(
        DcrRegistrationRequest request,
        string? initialAccessToken,
        CancellationToken ct = default)
    {
        // Validate IAT if required
        if (!_options.AllowOpenRegistration)
        {
            if (string.IsNullOrWhiteSpace(initialAccessToken))
                throw new DcrException("invalid_token", "An initial access token is required for registration.");

            await ValidateAndConsumeInitialAccessTokenAsync(initialAccessToken, ct);
        }

        // Validate software_statement if present or required
        SoftwareStatementClaims? ssClaims = null;
        if (!string.IsNullOrWhiteSpace(request.SoftwareStatement))
        {
            ssClaims = await ValidateSoftwareStatementAsync(request.SoftwareStatement, ct);
            if (ssClaims is null)
                throw new DcrException("invalid_software_statement", "The software_statement JWT could not be validated.");
        }
        else if (_options.RequireSoftwareStatement)
        {
            throw new DcrException("invalid_client_metadata", "A software_statement is required.");
        }

        // Validate metadata fields
        ValidateMetadata(request);

        // Determine effective metadata (software_statement claims override request fields per RFC 7591 §2.3)
        DcrRegistrationRequest effective = MergeWithSoftwareStatement(request, ssClaims);

        // Determine client type and auth method
        string tokenEndpointAuthMethod = effective.TokenEndpointAuthMethod ?? _options.DefaultTokenEndpointAuthMethod;
        ClientType clientType = DetermineClientType(tokenEndpointAuthMethod);
        bool requireSecret = tokenEndpointAuthMethod != "none";

        // Create the Client entity
        Guid? tenantId = _tenantProvider.GetCurrentTenantId();
        string clientId = GenerateClientId();

        var client = new Client
        {
            Id = Guid.NewGuid(),
            TenantId = tenantId.GetValueOrDefault(),
            ClientId = clientId,
            ClientName = effective.ClientName ?? clientId,
            ClientType = clientType,
            IsActive = true,
            RequireClientSecret = requireSecret,
            RequirePkce = effective.GrantTypes?.Contains("authorization_code") == true,
            AllowedGrantTypes = string.Join(",", effective.GrantTypes ?? ["client_credentials"]),
            AccessTokenLifetimeSeconds = 300,
            AllowOfflineAccess = effective.GrantTypes?.Contains("refresh_token") == true,
            AccessTokenFormat = AccessTokenFormat.Jwt,
            TokenEndpointAuthMethod = tokenEndpointAuthMethod,
            ClientUri = effective.ClientUri,
            LogoUri = effective.LogoUri,
            TosUri = effective.TosUri,
            PolicyUri = effective.PolicyUri,
            Contacts = effective.Contacts is { Count: > 0 } ? string.Join(",", effective.Contacts) : null,
            SoftwareId = effective.SoftwareId,
            SoftwareVersion = effective.SoftwareVersion,
            ApplicationType = effective.ApplicationType ?? "web",
            SubjectType = ParseSubjectType(effective.SubjectType),
            SectorIdentifierUri = effective.SectorIdentifierUri,
            BackChannelLogoutUri = effective.BackChannelLogoutUri,
            BackChannelLogoutSessionRequired = effective.BackChannelLogoutSessionRequired ?? false,
            FrontChannelLogoutUri = effective.FrontChannelLogoutUri,
            FrontChannelLogoutSessionRequired = effective.FrontChannelLogoutSessionRequired ?? false,
            CreatedAt = DateTimeOffset.UtcNow,
            UpdatedAt = DateTimeOffset.UtcNow
        };

        // Handle JWKS (inline or URI)
        if (effective.Jwks is not null)
        {
            client.Jwks = JsonSerializer.Serialize(effective.Jwks);
        }
        if (!string.IsNullOrWhiteSpace(effective.JwksUri))
        {
            client.JwksUri = effective.JwksUri;
        }

        // Generate client secret for confidential clients
        string? plainSecret = null;
        long? secretExpiresAt = null;
        if (requireSecret)
        {
            plainSecret = GenerateSecret();
            string hashedSecret = _passwordHasher.HashPassword(plainSecret);

            DateTimeOffset? expiresAt = _options.DefaultClientSecretLifetimeSeconds > 0
                ? DateTimeOffset.UtcNow.AddSeconds(_options.DefaultClientSecretLifetimeSeconds)
                : null;

            secretExpiresAt = expiresAt?.ToUnixTimeSeconds() ?? 0;

            client.Secrets =
            [
                new ClientSecret
                {
                    Id = Guid.NewGuid(),
                    HashedValue = hashedSecret,
                    Description = "Initial secret (DCR)",
                    ExpiresAt = expiresAt,
                    IsActive = true,
                    CreatedAt = DateTimeOffset.UtcNow
                }
            ];
        }

        // Add redirect URIs
        if (effective.RedirectUris is { Count: > 0 })
        {
            client.RedirectUris = effective.RedirectUris
                .Select(uri => new ClientRedirectUri
                {
                    Id = Guid.NewGuid(),
                    Uri = uri,
                    CreatedAt = DateTimeOffset.UtcNow
                })
                .ToList();
        }

        // Add scopes — resolve scope names to Scope entities
        if (!string.IsNullOrWhiteSpace(effective.Scope))
        {
            string[] scopeNames = effective.Scope.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            List<Scope> scopes = await _db.Set<Scope>()
                .Where(s => scopeNames.Contains(s.Name))
                .ToListAsync(ct);

            client.Scopes = scopes
                .Select(s => new ClientScope
                {
                    Id = Guid.NewGuid(),
                    ScopeId = s.Id,
                    CreatedAt = DateTimeOffset.UtcNow
                })
                .ToList();
        }

        // Generate registration access token
        string? plainRat = null;
        if (_options.IssueRegistrationAccessToken)
        {
            plainRat = GenerateSecret();
            client.RegistrationAccessTokenHash = HashToken(plainRat);
        }

        // Persist via EF
        _db.Clients.Add(client);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("Dynamically registered client {ClientId} ({ClientName})", client.ClientId, client.ClientName);

        await _eventPublisher.PublishAsync(new DomainEvent(
            Id: Guid.NewGuid(),
            EventType: EventType.ClientCreated,
            TenantId: tenantId,
            ActorType: ActorType.System,
            ActorId: "dcr",
            TargetType: "Client",
            TargetId: client.Id.ToString(),
            Timestamp: DateTimeOffset.UtcNow,
            CorrelationId: null,
            Data: null
        ), ct);

        return BuildResponse(client, plainSecret, secretExpiresAt, plainRat);
    }

    /// <inheritdoc />
    public async Task<DcrRegistrationResponse> ReadAsync(
        string clientId,
        string registrationAccessToken,
        CancellationToken ct = default)
    {
        Client client = await FindAndAuthenticateAsync(clientId, registrationAccessToken, ct);
        return BuildResponse(client, clientSecret: null, clientSecretExpiresAt: null, registrationAccessToken: null);
    }

    /// <inheritdoc />
    public async Task<DcrRegistrationResponse> UpdateAsync(
        string clientId,
        string registrationAccessToken,
        DcrRegistrationRequest request,
        CancellationToken ct = default)
    {
        Client client = await FindAndAuthenticateAsync(clientId, registrationAccessToken, ct);

        ValidateMetadata(request);

        // Update metadata fields
        if (request.ClientName is not null) client.ClientName = request.ClientName;
        if (request.ClientUri is not null) client.ClientUri = request.ClientUri;
        if (request.LogoUri is not null) client.LogoUri = request.LogoUri;
        if (request.TosUri is not null) client.TosUri = request.TosUri;
        if (request.PolicyUri is not null) client.PolicyUri = request.PolicyUri;
        if (request.Contacts is not null) client.Contacts = string.Join(",", request.Contacts);
        if (request.TokenEndpointAuthMethod is not null) client.TokenEndpointAuthMethod = request.TokenEndpointAuthMethod;
        if (request.SubjectType is not null) client.SubjectType = ParseSubjectType(request.SubjectType);
        if (request.SectorIdentifierUri is not null) client.SectorIdentifierUri = request.SectorIdentifierUri;
        if (request.BackChannelLogoutUri is not null) client.BackChannelLogoutUri = request.BackChannelLogoutUri;
        if (request.BackChannelLogoutSessionRequired.HasValue) client.BackChannelLogoutSessionRequired = request.BackChannelLogoutSessionRequired.Value;
        if (request.FrontChannelLogoutUri is not null) client.FrontChannelLogoutUri = request.FrontChannelLogoutUri;
        if (request.FrontChannelLogoutSessionRequired.HasValue) client.FrontChannelLogoutSessionRequired = request.FrontChannelLogoutSessionRequired.Value;
        if (request.ApplicationType is not null) client.ApplicationType = request.ApplicationType;

        // Update grant types
        if (request.GrantTypes is { Count: > 0 })
        {
            ValidateGrantTypes(request.GrantTypes);
            client.AllowedGrantTypes = string.Join(",", request.GrantTypes);
            client.AllowOfflineAccess = request.GrantTypes.Contains("refresh_token");
        }

        // Update redirect URIs
        if (request.RedirectUris is not null)
        {
            // Remove existing and replace
            _db.Set<ClientRedirectUri>().RemoveRange(client.RedirectUris);
            client.RedirectUris = request.RedirectUris
                .Select(uri => new ClientRedirectUri
                {
                    Id = Guid.NewGuid(),
                    Uri = uri,
                    CreatedAt = DateTimeOffset.UtcNow
                })
                .ToList();
        }

        // Update JWKS
        if (request.Jwks is not null)
        {
            client.Jwks = JsonSerializer.Serialize(request.Jwks);
            client.JwksUri = null; // mutually exclusive
        }
        else if (request.JwksUri is not null)
        {
            client.JwksUri = request.JwksUri;
            client.Jwks = null; // mutually exclusive
        }

        // Update scopes
        if (request.Scope is not null)
        {
            _db.Set<ClientScope>().RemoveRange(client.Scopes);
            string[] scopeNames = request.Scope.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            List<Scope> scopes = await _db.Set<Scope>()
                .Where(s => scopeNames.Contains(s.Name))
                .ToListAsync(ct);

            client.Scopes = scopes
                .Select(s => new ClientScope
                {
                    Id = Guid.NewGuid(),
                    ScopeId = s.Id,
                    CreatedAt = DateTimeOffset.UtcNow
                })
                .ToList();
        }

        // Optionally rotate registration access token
        string? newRat = null;
        if (_options.IssueRegistrationAccessToken)
        {
            newRat = GenerateSecret();
            client.RegistrationAccessTokenHash = HashToken(newRat);
        }

        client.UpdatedAt = DateTimeOffset.UtcNow;
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("Updated dynamically registered client {ClientId}", client.ClientId);

        return BuildResponse(client, clientSecret: null, clientSecretExpiresAt: null, registrationAccessToken: newRat);
    }

    /// <inheritdoc />
    public async Task DeleteAsync(
        string clientId,
        string registrationAccessToken,
        CancellationToken ct = default)
    {
        Client client = await FindAndAuthenticateAsync(clientId, registrationAccessToken, ct);

        _db.Clients.Remove(client);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("Deleted dynamically registered client {ClientId}", client.ClientId);

        await _eventPublisher.PublishAsync(new DomainEvent(
            Id: Guid.NewGuid(),
            EventType: EventType.ClientDeleted,
            TenantId: client.TenantId,
            ActorType: ActorType.System,
            ActorId: "dcr",
            TargetType: "Client",
            TargetId: client.Id.ToString(),
            Timestamp: DateTimeOffset.UtcNow,
            CorrelationId: null,
            Data: null
        ), ct);
    }

    /// <inheritdoc />
    public async Task<SoftwareStatementClaims?> ValidateSoftwareStatementAsync(
        string softwareStatement,
        CancellationToken ct = default)
    {
        var handler = new JsonWebTokenHandler();

        if (!handler.CanReadToken(softwareStatement))
            return null;

        JsonWebToken jwt = handler.ReadJsonWebToken(softwareStatement);
        string? issuer = jwt.Issuer;

        if (string.IsNullOrWhiteSpace(issuer))
            return null;

        // Check trusted issuers
        if (_options.TrustedSoftwareStatementIssuers.Length == 0 ||
            !_options.TrustedSoftwareStatementIssuers.Contains(issuer))
        {
            _logger.LogWarning("Software statement from untrusted issuer {Issuer}", issuer);
            return null;
        }

        // Get JWKS URI for this issuer
        if (!_options.TrustedIssuerJwksUris.TryGetValue(issuer, out string? jwksUri) ||
            string.IsNullOrWhiteSpace(jwksUri))
        {
            _logger.LogWarning("No JWKS URI configured for trusted issuer {Issuer}", issuer);
            return null;
        }

        // Validate signature
        try
        {
            var validationParameters = new TokenValidationParameters
            {
                ValidIssuer = issuer,
                ValidateAudience = false, // Software statements may not have audience
                ValidateLifetime = true,
                IssuerSigningKeyResolver = (token, securityToken, kid, parameters) =>
                {
                    // In production, fetch from JWKS URI with caching
                    // For now, return empty — the caller should pre-configure keys
                    return [];
                }
            };

            Microsoft.IdentityModel.Tokens.TokenValidationResult result = await handler.ValidateTokenAsync(softwareStatement, validationParameters);
            if (!result.IsValid)
            {
                _logger.LogWarning("Software statement validation failed: {Error}", result.Exception?.Message);
                return null;
            }

            return new SoftwareStatementClaims
            {
                Issuer = issuer,
                SoftwareId = jwt.GetClaim("software_id")?.Value,
                SoftwareVersion = jwt.GetClaim("software_version")?.Value,
                ClientName = jwt.GetClaim("client_name")?.Value,
                ClientUri = jwt.GetClaim("client_uri")?.Value,
                LogoUri = jwt.GetClaim("logo_uri")?.Value,
                TosUri = jwt.GetClaim("tos_uri")?.Value,
                PolicyUri = jwt.GetClaim("policy_uri")?.Value,
                TokenEndpointAuthMethod = jwt.GetClaim("token_endpoint_auth_method")?.Value,
                Scope = jwt.GetClaim("scope")?.Value
            };
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Software statement validation threw an exception");
            return null;
        }
    }

    // ── Private helpers ──────────────────────────────────────────

    private async Task<Client> FindAndAuthenticateAsync(
        string clientId, string registrationAccessToken, CancellationToken ct)
    {
        Client? client = await _db.Clients
            .Include(c => c.RedirectUris)
            .Include(c => c.Scopes).ThenInclude(cs => cs.Scope)
            .Include(c => c.Secrets)
            .FirstOrDefaultAsync(c => c.ClientId == clientId, ct);

        if (client is null)
            throw new DcrException("invalid_client", "Client not found.");

        if (string.IsNullOrWhiteSpace(client.RegistrationAccessTokenHash))
            throw new DcrException("invalid_client", "Client was not dynamically registered.");

        string providedHash = HashToken(registrationAccessToken);
        if (!CryptographicOperations.FixedTimeEquals(
                Encoding.UTF8.GetBytes(client.RegistrationAccessTokenHash),
                Encoding.UTF8.GetBytes(providedHash)))
        {
            throw new DcrException("invalid_token", "Invalid registration access token.");
        }

        return client;
    }

    private async Task ValidateAndConsumeInitialAccessTokenAsync(string token, CancellationToken ct)
    {
        string hash = HashToken(token);
        InitialAccessToken? iat = await _db.Set<InitialAccessToken>()
            .FirstOrDefaultAsync(t => t.HashedValue == hash, ct);

        if (iat is null)
            throw new DcrException("invalid_token", "Invalid initial access token.");

        if (iat.IsRevoked)
            throw new DcrException("invalid_token", "Initial access token has been revoked.");

        if (iat.ExpiresAt.HasValue && iat.ExpiresAt.Value < DateTimeOffset.UtcNow)
            throw new DcrException("invalid_token", "Initial access token has expired.");

        if (iat.MaxUsages.HasValue && iat.UsageCount >= iat.MaxUsages.Value)
            throw new DcrException("invalid_token", "Initial access token has reached its usage limit.");

        iat.UsageCount++;
        await _db.SaveChangesAsync(ct);
    }

    private void ValidateMetadata(DcrRegistrationRequest request)
    {
        // Validate redirect URIs
        if (request.RedirectUris is { Count: > 0 })
        {
            foreach (string uri in request.RedirectUris)
            {
                if (!Uri.TryCreate(uri, UriKind.Absolute, out Uri? parsed))
                    throw new DcrException("invalid_redirect_uri", $"Invalid redirect URI: {uri}");

                // Web clients must use HTTPS (except localhost for dev)
                if (request.ApplicationType != "native" &&
                    parsed.Scheme != "https" &&
                    parsed.Host != "localhost" &&
                    parsed.Host != "127.0.0.1")
                {
                    throw new DcrException("invalid_redirect_uri", "Web clients must use HTTPS redirect URIs.");
                }

                // Fragment not allowed per RFC 6749 §3.1.2
                if (!string.IsNullOrEmpty(parsed.Fragment))
                    throw new DcrException("invalid_redirect_uri", "Redirect URIs must not contain a fragment component.");
            }
        }

        // Validate grant types
        if (request.GrantTypes is { Count: > 0 })
        {
            ValidateGrantTypes(request.GrantTypes);
        }

        // Validate token_endpoint_auth_method
        if (request.TokenEndpointAuthMethod is not null &&
            !_options.AllowedTokenEndpointAuthMethods.Contains(request.TokenEndpointAuthMethod))
        {
            throw new DcrException("invalid_client_metadata",
                $"Unsupported token_endpoint_auth_method: {request.TokenEndpointAuthMethod}");
        }

        // Validate application_type
        if (request.ApplicationType is not null &&
            request.ApplicationType != "web" &&
            request.ApplicationType != "native")
        {
            throw new DcrException("invalid_client_metadata",
                "application_type must be 'web' or 'native'.");
        }

        // Validate jwks and jwks_uri mutual exclusivity
        if (request.Jwks is not null && !string.IsNullOrWhiteSpace(request.JwksUri))
        {
            throw new DcrException("invalid_client_metadata",
                "jwks and jwks_uri are mutually exclusive.");
        }

        // Validate subject_type
        if (request.SubjectType is not null &&
            request.SubjectType != "public" &&
            request.SubjectType != "pairwise")
        {
            throw new DcrException("invalid_client_metadata",
                "subject_type must be 'public' or 'pairwise'.");
        }

        // Validate URIs
        ValidateOptionalUri(request.ClientUri, "client_uri");
        ValidateOptionalUri(request.LogoUri, "logo_uri");
        ValidateOptionalUri(request.TosUri, "tos_uri");
        ValidateOptionalUri(request.PolicyUri, "policy_uri");
        ValidateOptionalUri(request.JwksUri, "jwks_uri");
        ValidateOptionalUri(request.SectorIdentifierUri, "sector_identifier_uri");
    }

    private void ValidateGrantTypes(IReadOnlyList<string> grantTypes)
    {
        foreach (string gt in grantTypes)
        {
            if (!_options.AllowedGrantTypes.Contains(gt))
            {
                throw new DcrException("invalid_client_metadata",
                    $"Unsupported grant type: {gt}");
            }
        }
    }

    private static void ValidateOptionalUri(string? uri, string fieldName)
    {
        if (uri is not null && !Uri.TryCreate(uri, UriKind.Absolute, out _))
            throw new DcrException("invalid_client_metadata", $"Invalid {fieldName}: {uri}");
    }

    private static DcrRegistrationRequest MergeWithSoftwareStatement(
        DcrRegistrationRequest request, SoftwareStatementClaims? ss)
    {
        if (ss is null) return request;

        // Per RFC 7591 §2.3: claims in the software_statement take precedence
        return request with
        {
            ClientName = ss.ClientName ?? request.ClientName,
            ClientUri = ss.ClientUri ?? request.ClientUri,
            LogoUri = ss.LogoUri ?? request.LogoUri,
            TosUri = ss.TosUri ?? request.TosUri,
            PolicyUri = ss.PolicyUri ?? request.PolicyUri,
            Contacts = ss.Contacts ?? request.Contacts,
            RedirectUris = ss.RedirectUris ?? request.RedirectUris,
            GrantTypes = ss.GrantTypes ?? request.GrantTypes,
            ResponseTypes = ss.ResponseTypes ?? request.ResponseTypes,
            TokenEndpointAuthMethod = ss.TokenEndpointAuthMethod ?? request.TokenEndpointAuthMethod,
            Scope = ss.Scope ?? request.Scope,
            SoftwareId = ss.SoftwareId ?? request.SoftwareId,
            SoftwareVersion = ss.SoftwareVersion ?? request.SoftwareVersion
        };
    }

    private static ClientType DetermineClientType(string authMethod)
    {
        return authMethod switch
        {
            "none" => ClientType.Public,
            _ => ClientType.Confidential
        };
    }

    private static SubjectType ParseSubjectType(string? value)
    {
        return value?.ToLowerInvariant() switch
        {
            "pairwise" => SubjectType.Pairwise,
            _ => SubjectType.Public
        };
    }

    private DcrRegistrationResponse BuildResponse(
        Client client,
        string? clientSecret,
        long? clientSecretExpiresAt,
        string? registrationAccessToken)
    {
        return new DcrRegistrationResponse
        {
            ClientId = client.ClientId,
            ClientSecret = clientSecret,
            ClientIdIssuedAt = client.CreatedAt.ToUnixTimeSeconds(),
            ClientSecretExpiresAt = clientSecret is not null ? clientSecretExpiresAt : null,
            RegistrationAccessToken = registrationAccessToken,
            RegistrationClientUri = registrationAccessToken is not null
                ? $"/connect/register/{client.ClientId}"
                : null,
            RedirectUris = client.RedirectUris.Count > 0
                ? client.RedirectUris.Select(r => r.Uri).ToList()
                : null,
            TokenEndpointAuthMethod = client.TokenEndpointAuthMethod,
            GrantTypes = !string.IsNullOrWhiteSpace(client.AllowedGrantTypes)
                ? client.AllowedGrantTypes.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList()
                : null,
            ClientName = client.ClientName,
            ClientUri = client.ClientUri,
            LogoUri = client.LogoUri,
            Scope = client.Scopes.Count > 0
                ? string.Join(" ", client.Scopes.Where(s => s.Scope is not null).Select(s => s.Scope.Name))
                : null,
            Contacts = !string.IsNullOrWhiteSpace(client.Contacts)
                ? client.Contacts.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList()
                : null,
            TosUri = client.TosUri,
            PolicyUri = client.PolicyUri,
            JwksUri = client.JwksUri,
            Jwks = client.Jwks is not null ? JsonSerializer.Deserialize<object>(client.Jwks) : null,
            SoftwareId = client.SoftwareId,
            SoftwareVersion = client.SoftwareVersion,
            ApplicationType = client.ApplicationType,
            BackChannelLogoutUri = client.BackChannelLogoutUri,
            BackChannelLogoutSessionRequired = client.BackChannelLogoutSessionRequired ? true : null,
            FrontChannelLogoutUri = client.FrontChannelLogoutUri,
            FrontChannelLogoutSessionRequired = client.FrontChannelLogoutSessionRequired ? true : null,
            SubjectType = client.SubjectType.ToString().ToLowerInvariant(),
            SectorIdentifierUri = client.SectorIdentifierUri
        };
    }

    private static string GenerateClientId()
    {
        // URL-safe random string, 32 characters
        byte[] bytes = RandomNumberGenerator.GetBytes(24);
        return Convert.ToBase64String(bytes)
            .Replace('+', '-')
            .Replace('/', '_')
            .TrimEnd('=');
    }

    private static string GenerateSecret()
    {
        byte[] bytes = RandomNumberGenerator.GetBytes(32);
        return Convert.ToBase64String(bytes)
            .Replace('+', '-')
            .Replace('/', '_')
            .TrimEnd('=');
    }

    private static string HashToken(string token)
    {
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(token));
        return Convert.ToHexStringLower(hash);
    }
}

/// <summary>
/// Options for the DCR service, populated from <see cref="Gatekeeper.Server.Configuration.DcrOptions"/>.
/// This lives in Infrastructure so the service doesn't depend on Server.
/// </summary>
public sealed class DcrServiceOptions
{
    /// <summary>Whether open registration is allowed.</summary>
    public bool AllowOpenRegistration { get; set; }

    /// <summary>Whether a software_statement is required.</summary>
    public bool RequireSoftwareStatement { get; set; }

    /// <summary>Trusted software statement issuers.</summary>
    public string[] TrustedSoftwareStatementIssuers { get; set; } = [];

    /// <summary>JWKS URIs keyed by issuer identifier.</summary>
    public Dictionary<string, string> TrustedIssuerJwksUris { get; set; } = new();

    /// <summary>Default token endpoint auth method for new clients.</summary>
    public string DefaultTokenEndpointAuthMethod { get; set; } = "client_secret_basic";

    /// <summary>Allowed grant types for DCR.</summary>
    public string[] AllowedGrantTypes { get; set; } = [];

    /// <summary>Allowed token endpoint auth methods.</summary>
    public string[] AllowedTokenEndpointAuthMethods { get; set; } = [];

    /// <summary>Default client secret lifetime in seconds (0 = non-expiring).</summary>
    public int DefaultClientSecretLifetimeSeconds { get; set; }

    /// <summary>Whether to issue a registration access token.</summary>
    public bool IssueRegistrationAccessToken { get; set; } = true;
}

/// <summary>
/// Exception thrown for DCR-specific errors per RFC 7591 §3.2.2.
/// </summary>
public sealed class DcrException : Exception
{
    /// <summary>RFC 7591 error code.</summary>
    public string ErrorCode { get; }

    /// <summary>Human-readable error description.</summary>
    public string ErrorDescription { get; }

    public DcrException(string errorCode, string errorDescription)
        : base(errorDescription)
    {
        ErrorCode = errorCode;
        ErrorDescription = errorDescription;
    }
}
