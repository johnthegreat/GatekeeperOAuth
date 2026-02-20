using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Infrastructure.Configuration;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Gatekeeper.Infrastructure.Security;

/// <summary>
/// Validates software_statement JWTs per RFC 7591 section 2.3.
/// Resolves the issuer's JWKS endpoint, verifies the JWT signature, and extracts metadata claims.
/// Maintains a configurable list of trusted issuer JWKS URIs.
/// </summary>
public sealed class SoftwareStatementValidator : ISoftwareStatementValidator
{
    private readonly SoftwareStatementOptions _options;
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly ILogger<SoftwareStatementValidator> _logger;

    /// <summary>
    /// Initializes a new instance of <see cref="SoftwareStatementValidator"/>.
    /// </summary>
    /// <param name="options">Trusted issuer configuration.</param>
    /// <param name="httpClientFactory">HTTP client factory for fetching JWKS endpoints.</param>
    /// <param name="logger">Logger instance.</param>
    public SoftwareStatementValidator(
        IOptions<SoftwareStatementOptions> options,
        IHttpClientFactory httpClientFactory,
        ILogger<SoftwareStatementValidator> logger)
    {
        _options = options.Value;
        _httpClientFactory = httpClientFactory;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<SoftwareStatementClaims?> ValidateAsync(string softwareStatement, CancellationToken ct = default)
    {
        var handler = new JsonWebTokenHandler();

        if (!handler.CanReadToken(softwareStatement))
        {
            _logger.LogWarning("Software statement is not a valid JWT");
            return null;
        }

        JsonWebToken jwt = handler.ReadJsonWebToken(softwareStatement);
        string? issuer = jwt.Issuer;

        if (string.IsNullOrWhiteSpace(issuer))
        {
            _logger.LogWarning("Software statement has no issuer claim");
            return null;
        }

        // Check trusted issuers
        if (!_options.TrustedIssuers.TryGetValue(issuer, out string? jwksUri) ||
            string.IsNullOrWhiteSpace(jwksUri))
        {
            _logger.LogWarning("Software statement from untrusted or unconfigured issuer {Issuer}", issuer);
            return null;
        }

        try
        {
            // Fetch JWKS from the issuer's endpoint
            HttpClient httpClient = _httpClientFactory.CreateClient("SoftwareStatementValidator");
            string jwksJson = await httpClient.GetStringAsync(jwksUri, ct);
            JsonWebKeySet jwks = new(jwksJson);

            var validationParameters = new TokenValidationParameters
            {
                ValidIssuer = issuer,
                ValidateAudience = false, // Software statements typically do not have an audience
                ValidateLifetime = true,
                IssuerSigningKeys = jwks.GetSigningKeys(),
                ClockSkew = TimeSpan.FromMinutes(5)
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
                Scope = jwt.GetClaim("scope")?.Value,
                RedirectUris = ExtractStringArrayClaim(jwt, "redirect_uris"),
                GrantTypes = ExtractStringArrayClaim(jwt, "grant_types"),
                ResponseTypes = ExtractStringArrayClaim(jwt, "response_types"),
                Contacts = ExtractStringArrayClaim(jwt, "contacts")
            };
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogWarning(ex, "Software statement validation threw an exception for issuer {Issuer}", issuer);
            return null;
        }
    }

    /// <summary>
    /// Extracts a JSON array claim from a JWT as a list of strings.
    /// Returns null if the claim is not present.
    /// </summary>
    private static IReadOnlyList<string>? ExtractStringArrayClaim(JsonWebToken jwt, string claimType)
    {
        IEnumerable<System.Security.Claims.Claim> claims = jwt.GetClaim(claimType) is { } claim
            ? [claim]
            : [];

        // JWT array claims may be serialized as JSON arrays in a single claim value
        foreach (System.Security.Claims.Claim c in claims)
        {
            if (c.Value.StartsWith('['))
            {
                try
                {
                    List<string>? values = System.Text.Json.JsonSerializer.Deserialize<List<string>>(c.Value);
                    return values;
                }
                catch
                {
                    // Fall through to single-value handling
                }
            }

            return [c.Value];
        }

        return null;
    }
}
