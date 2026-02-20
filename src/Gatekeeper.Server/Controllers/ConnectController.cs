using System.Text.Json.Serialization;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Server.Configuration;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// OAuth 2.0 / OIDC Connect endpoints.
/// POST /connect/token  — RFC 6749 token endpoint
/// POST /connect/revoke — RFC 7009 token revocation
/// POST /connect/introspect — RFC 7662 token introspection
/// POST /connect/device_authorization — RFC 8628 device authorization
/// </summary>
[ApiController]
[Route("connect")]
public sealed class ConnectController : ControllerBase
{
    private readonly IEnumerable<IGrantHandler> _grantHandlers;
    private readonly IEnumerable<IClientAuthenticator> _clientAuthenticators;
    private readonly ITokenService _tokenService;
    private readonly IOpaqueTokenService _opaqueTokenService;
    private readonly ITokenRevocationStore _revocationStore;
    private readonly IDeviceCodeStore _deviceCodeStore;
    private readonly IPushedAuthorizationRequestStore _parStore;
    private readonly IDPoPProofValidator _dpopValidator;
    private readonly DPoPOptions _dpopOptions;
    private readonly ILogger<ConnectController> _logger;

    public ConnectController(
        IEnumerable<IGrantHandler> grantHandlers,
        IEnumerable<IClientAuthenticator> clientAuthenticators,
        ITokenService tokenService,
        IOpaqueTokenService opaqueTokenService,
        ITokenRevocationStore revocationStore,
        IDeviceCodeStore deviceCodeStore,
        IPushedAuthorizationRequestStore parStore,
        IDPoPProofValidator dpopValidator,
        IOptions<DPoPOptions> dpopOptions,
        ILogger<ConnectController> logger)
    {
        _grantHandlers = grantHandlers;
        _clientAuthenticators = clientAuthenticators;
        _tokenService = tokenService;
        _opaqueTokenService = opaqueTokenService;
        _revocationStore = revocationStore;
        _deviceCodeStore = deviceCodeStore;
        _parStore = parStore;
        _dpopValidator = dpopValidator;
        _dpopOptions = dpopOptions.Value;
        _logger = logger;
    }

    /// <summary>
    /// OAuth 2.0 Token endpoint (RFC 6749 §3.2).
    /// Routes to the correct grant handler by grant_type parameter.
    /// </summary>
    [HttpPost("token")]
    [Consumes("application/x-www-form-urlencoded")]
    [Produces("application/json")]
    public async Task<IActionResult> Token(CancellationToken ct)
    {
        IFormCollection form = await Request.ReadFormAsync(ct);
        var formDict = FormToDictionary(form);

        if (!formDict.TryGetValue("grant_type", out string? grantType)
            || string.IsNullOrWhiteSpace(grantType))
        {
            return BadRequest(new TokenErrorResponse("invalid_request", "grant_type is required."));
        }

        // Authenticate the client.
        ClientAuthenticationContext authContext = BuildAuthContext(formDict);
        AuthenticatedClient? authenticatedClient = null;

        foreach (IClientAuthenticator authenticator in _clientAuthenticators)
        {
            authenticatedClient = await authenticator.AuthenticateAsync(authContext, ct);
            if (authenticatedClient is not null)
                break;
        }

        if (authenticatedClient is null)
        {
            _logger.LogInformation("Client authentication failed for token request");
            return Unauthorized(new TokenErrorResponse("invalid_client", "Client authentication failed."));
        }

        // Find the grant handler.
        IGrantHandler? handler = _grantHandlers.FirstOrDefault(h => h.GrantType == grantType);
        if (handler is null)
        {
            return BadRequest(new TokenErrorResponse(
                "unsupported_grant_type",
                $"Grant type '{grantType}' is not supported."));
        }

        // Parse requested scopes.
        formDict.TryGetValue("scope", out string? scopeParam);
        IReadOnlyList<string> scopes = scopeParam?
            .Split(' ', StringSplitOptions.RemoveEmptyEntries)
            ?? [];

        // ── DPoP proof validation (RFC 9449) ──────────────────────
        string? dpopProof = Request.Headers["DPoP"].FirstOrDefault();
        string? dpopJkt = null;

        if (!string.IsNullOrEmpty(dpopProof) && _dpopOptions.Enabled)
        {
            string httpUri = $"{Request.Scheme}://{Request.Host}{Request.Path}";

            DPoPValidationResult dpopResult = await _dpopValidator.ValidateProofAsync(
                dpopProof, Request.Method, httpUri, expectedAccessTokenHash: null, ct);

            if (dpopResult.RequiresNonce)
            {
                string nonce = _dpopValidator.GenerateNonce();
                Response.Headers["DPoP-Nonce"] = nonce;
                return BadRequest(new TokenErrorResponse("use_dpop_nonce", "DPoP nonce required."));
            }

            if (!dpopResult.IsValid)
            {
                return BadRequest(new TokenErrorResponse(
                    dpopResult.Error ?? "invalid_dpop_proof",
                    dpopResult.ErrorDescription));
            }

            dpopJkt = dpopResult.JwkThumbprint;

            // Always include a fresh nonce in the response for next request.
            Response.Headers["DPoP-Nonce"] = _dpopValidator.GenerateNonce();
        }

        var grantRequest = new GrantRequest(
            grantType,
            authenticatedClient.OAuthClientId,
            scopes,
            formDict,
            authenticatedClient,
            DPoPJkt: dpopJkt);

        GrantResult result = await handler.HandleAsync(grantRequest, ct);

        if (!result.Success)
        {
            return BadRequest(new TokenErrorResponse(
                result.Error ?? "server_error",
                result.ErrorDescription));
        }

        // Determine token type: DPoP if proof was provided, otherwise Bearer.
        string tokenType = dpopJkt is not null ? "DPoP" : (result.TokenType ?? "Bearer");

        // RFC 6749 §5.1 — successful response.
        var response = new Dictionary<string, object?>
        {
            ["access_token"] = result.AccessToken,
            ["token_type"] = tokenType,
            ["expires_in"] = result.ExpiresIn
        };

        if (result.Scope is not null)
            response["scope"] = result.Scope;
        if (result.RefreshToken is not null)
            response["refresh_token"] = result.RefreshToken;
        if (result.IdToken is not null)
            response["id_token"] = result.IdToken;

        // RFC 9396: Include authorization_details in token response when present
        if (result.AuthorizationDetails is { Count: > 0 })
            response["authorization_details"] = result.AuthorizationDetails;

        Response.Headers.CacheControl = "no-store";
        Response.Headers.Pragma = "no-cache";

        return Ok(response);
    }

    /// <summary>
    /// OAuth 2.0 Token Revocation endpoint (RFC 7009).
    /// </summary>
    [HttpPost("revoke")]
    [Consumes("application/x-www-form-urlencoded")]
    [Produces("application/json")]
    public async Task<IActionResult> Revoke(CancellationToken ct)
    {
        IFormCollection form = await Request.ReadFormAsync(ct);
        var formDict = FormToDictionary(form);

        // Authenticate the client.
        ClientAuthenticationContext authContext = BuildAuthContext(formDict);
        AuthenticatedClient? authenticatedClient = null;

        foreach (IClientAuthenticator authenticator in _clientAuthenticators)
        {
            authenticatedClient = await authenticator.AuthenticateAsync(authContext, ct);
            if (authenticatedClient is not null)
                break;
        }

        if (authenticatedClient is null)
        {
            return Unauthorized(new TokenErrorResponse("invalid_client", "Client authentication failed."));
        }

        if (!formDict.TryGetValue("token", out string? token)
            || string.IsNullOrWhiteSpace(token))
        {
            // RFC 7009 §2.1: invalid tokens do not cause an error response.
            return Ok();
        }

        // Validate the token to extract the JTI and expiry.
        TokenValidationResult validation = await _tokenService.ValidateAccessTokenAsync(token, ct);

        if (validation.IsValid && validation.Claims is not null)
        {
            string? jti = validation.Claims.TryGetValue("jti", out object? jtiObj)
                ? jtiObj?.ToString()
                : null;

            long? exp = validation.Claims.TryGetValue("exp", out object? expObj)
                ? Convert.ToInt64(expObj)
                : null;

            if (jti is not null)
            {
                DateTimeOffset expiresAt = exp.HasValue
                    ? DateTimeOffset.FromUnixTimeSeconds(exp.Value)
                    : DateTimeOffset.UtcNow.AddHours(1);

                await _revocationStore.RevokeAsync(jti, expiresAt, ct);

                _logger.LogInformation(
                    "Token {Jti} revoked by client {ClientId}",
                    jti, authenticatedClient.OAuthClientId);
            }
        }

        // RFC 7009 §2.1: Always respond 200 OK regardless of token validity.
        return Ok();
    }

    /// <summary>
    /// OAuth 2.0 Token Introspection endpoint (RFC 7662).
    /// </summary>
    [HttpPost("introspect")]
    [Consumes("application/x-www-form-urlencoded")]
    [Produces("application/json")]
    public async Task<IActionResult> Introspect(CancellationToken ct)
    {
        IFormCollection form = await Request.ReadFormAsync(ct);
        var formDict = FormToDictionary(form);

        // Authenticate the client.
        ClientAuthenticationContext authContext = BuildAuthContext(formDict);
        AuthenticatedClient? authenticatedClient = null;

        foreach (IClientAuthenticator authenticator in _clientAuthenticators)
        {
            authenticatedClient = await authenticator.AuthenticateAsync(authContext, ct);
            if (authenticatedClient is not null)
                break;
        }

        if (authenticatedClient is null)
        {
            return Unauthorized(new TokenErrorResponse("invalid_client", "Client authentication failed."));
        }

        if (!formDict.TryGetValue("token", out string? token)
            || string.IsNullOrWhiteSpace(token))
        {
            return Ok(new { active = false });
        }

        // Route to appropriate introspection service based on token format
        if (token.StartsWith("ot_", StringComparison.Ordinal))
        {
            // Opaque token introspection
            Core.Models.OpaqueToken? opaqueToken = await _opaqueTokenService.IntrospectAsync(token, ct);

            if (opaqueToken is null)
            {
                return Ok(new { active = false });
            }

            var response = new Dictionary<string, object?>
            {
                ["active"] = true,
                ["scope"] = opaqueToken.Scopes,
                ["client_id"] = opaqueToken.Client.ClientId,
                ["exp"] = opaqueToken.ExpiresAt.ToUnixTimeSeconds(),
                ["iat"] = opaqueToken.CreatedAt.ToUnixTimeSeconds(),
                ["token_type"] = "Bearer"
            };

            if (opaqueToken.UserId.HasValue)
            {
                response["sub"] = opaqueToken.UserId.ToString();
                if (opaqueToken.User is not null)
                {
                    response["username"] = opaqueToken.User.Email;
                }
            }

            return Ok(response);
        }
        else
        {
            // JWT token introspection
            IntrospectionResult result = await _tokenService.IntrospectTokenAsync(token, ct);

            // RFC 7662 §2.2 — Introspection response.
            var response = new Dictionary<string, object?> { ["active"] = result.Active };

            if (result.Active)
            {
                if (result.Sub is not null) response["sub"] = result.Sub;
                if (result.ClientId is not null) response["client_id"] = result.ClientId;
                if (result.Scope is not null) response["scope"] = result.Scope;
                if (result.TokenType is not null) response["token_type"] = result.TokenType;
                if (result.Exp.HasValue) response["exp"] = result.Exp.Value;
                if (result.Iat.HasValue) response["iat"] = result.Iat.Value;
                if (result.Iss is not null) response["iss"] = result.Iss;
                if (result.Aud is not null) response["aud"] = result.Aud;
                if (result.Jti is not null) response["jti"] = result.Jti;
                if (result.CnfJkt is not null) response["cnf"] = new { jkt = result.CnfJkt };
            }

            return Ok(response);
        }
    }

    /// <summary>
    /// Pushed Authorization Request endpoint (RFC 9126 §3).
    /// Allows clients to push authorization parameters to the server and receive a request_uri.
    /// </summary>
    [HttpPost("par")]
    [Consumes("application/x-www-form-urlencoded")]
    [Produces("application/json")]
    public async Task<IActionResult> PushedAuthorizationRequest(CancellationToken ct)
    {
        IFormCollection form = await Request.ReadFormAsync(ct);
        var formDict = FormToDictionary(form);

        // Authenticate the client (RFC 9126 requires client authentication)
        ClientAuthenticationContext authContext = BuildAuthContext(formDict);
        AuthenticatedClient? authenticatedClient = null;

        foreach (IClientAuthenticator authenticator in _clientAuthenticators)
        {
            authenticatedClient = await authenticator.AuthenticateAsync(authContext, ct);
            if (authenticatedClient is not null)
                break;
        }

        if (authenticatedClient is null)
        {
            _logger.LogInformation("Client authentication failed for PAR request");
            return Unauthorized(new TokenErrorResponse("invalid_client", "Client authentication failed."));
        }

        // Serialize all authorization parameters (except client credentials) to JSON
        var parameters = new Dictionary<string, string>();
        foreach (var kvp in formDict)
        {
            // Exclude client credential parameters from storage
            if (kvp.Key.Equals("client_id", StringComparison.OrdinalIgnoreCase) ||
                kvp.Key.Equals("client_secret", StringComparison.OrdinalIgnoreCase) ||
                kvp.Key.Equals("client_assertion", StringComparison.OrdinalIgnoreCase) ||
                kvp.Key.Equals("client_assertion_type", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            parameters[kvp.Key] = kvp.Value;
        }

        string parametersJson = System.Text.Json.JsonSerializer.Serialize(parameters);

        // Create PAR with short expiration (RFC 9126 recommends 60-90 seconds)
        var par = new Core.Models.PushedAuthorizationRequest
        {
            ClientId = authenticatedClient.ClientId,
            ParametersJson = parametersJson,
            ExpiresAt = DateTimeOffset.UtcNow.AddSeconds(90) // 90-second expiry
        };

        string requestUri = await _parStore.CreateAsync(par, ct);

        var response = new
        {
            request_uri = requestUri,
            expires_in = 90 // Seconds
        };

        _logger.LogInformation("PAR created for client {ClientId}, expires {ExpiresAt}",
            authenticatedClient.ClientId, par.ExpiresAt);

        return Created(string.Empty, response);
    }

    /// <summary>
    /// OAuth 2.0 Device Authorization endpoint (RFC 8628 §3.1).
    /// Initiates the device authorization flow by generating device_code and user_code.
    /// </summary>
    [HttpPost("device_authorization")]
    [Consumes("application/x-www-form-urlencoded")]
    [Produces("application/json")]
    public async Task<IActionResult> DeviceAuthorization(CancellationToken ct)
    {
        IFormCollection form = await Request.ReadFormAsync(ct);
        var formDict = FormToDictionary(form);

        // Authenticate the client
        ClientAuthenticationContext authContext = BuildAuthContext(formDict);
        AuthenticatedClient? authenticatedClient = null;

        foreach (IClientAuthenticator authenticator in _clientAuthenticators)
        {
            authenticatedClient = await authenticator.AuthenticateAsync(authContext, ct);
            if (authenticatedClient is not null)
                break;
        }

        if (authenticatedClient is null)
        {
            _logger.LogInformation("Client authentication failed for device_authorization request");
            return Unauthorized(new TokenErrorResponse("invalid_client", "Client authentication failed."));
        }

        // Parse requested scopes (optional)
        formDict.TryGetValue("scope", out string? scopeParam);
        string scopes = scopeParam ?? string.Empty;

        // TODO: Validate that scopes are allowed for this client

        // Generate device code
        var deviceCode = new Core.Models.DeviceCode
        {
            ClientId = authenticatedClient.ClientId,
            Scopes = scopes,
            ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(10), // 10-minute expiry
            Interval = 5 // 5-second polling interval
        };

        (string plaintextDeviceCode, string userCode) = await _deviceCodeStore.CreateAsync(deviceCode, ct);

        // Build verification URI
        string baseUrl = $"{Request.Scheme}://{Request.Host}";
        string verificationUri = $"{baseUrl}/device";
        string verificationUriComplete = $"{verificationUri}?user_code={userCode}";

        var response = new
        {
            device_code = plaintextDeviceCode,
            user_code = userCode,
            verification_uri = verificationUri,
            verification_uri_complete = verificationUriComplete,
            expires_in = 600, // 10 minutes in seconds
            interval = 5 // Recommended polling interval in seconds
        };

        _logger.LogInformation("Device authorization initiated for client {ClientId}, user_code: {UserCode}",
            authenticatedClient.ClientId, userCode);

        return Ok(response);
    }

    // ── Private helpers ────────────────────────────────────────────

    private ClientAuthenticationContext BuildAuthContext(
        IReadOnlyDictionary<string, string> formParams)
    {
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        if (Request.Headers.Authorization.Count > 0)
            headers["Authorization"] = Request.Headers.Authorization.ToString();

        return new ClientAuthenticationContext(headers, formParams);
    }

    private static IReadOnlyDictionary<string, string> FormToDictionary(IFormCollection form)
    {
        var dict = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var kvp in form)
        {
            dict[kvp.Key] = kvp.Value.ToString();
        }
        return dict;
    }
}

/// <summary>
/// RFC 6749 §5.2 error response.
/// </summary>
internal sealed record TokenErrorResponse(
    string Error,
    string? ErrorDescription = null);
