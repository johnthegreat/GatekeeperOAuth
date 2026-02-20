using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using Gatekeeper.Server.Configuration;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// OIDC Authorization endpoint (RFC 6749 §3.1, OIDC Core §3.1.2).
/// Headless JSON API — no HTML rendering.
/// Supports SSO session sharing via cookie and prompt parameter handling.
/// </summary>
[ApiController]
[Route("connect")]
public sealed class AuthorizeController : ControllerBase
{
    internal const string SsoCookieName = "gk_sso";

    private readonly IClientService _clientService;
    private readonly ISessionStore _sessionStore;
    private readonly IConsentService _consentService;
    private readonly IAuthorizationCodeStore _codeStore;
    private readonly IPushedAuthorizationRequestStore _parStore;
    private readonly IRarService _rarService;
    private readonly ITenantProvider _tenantProvider;
    private readonly SecurityOptions _securityOptions;
    private readonly ServerOptions _serverOptions;
    private readonly ILogger<AuthorizeController> _logger;

    public AuthorizeController(
        IClientService clientService,
        ISessionStore sessionStore,
        IConsentService consentService,
        IAuthorizationCodeStore codeStore,
        IPushedAuthorizationRequestStore parStore,
        IRarService rarService,
        ITenantProvider tenantProvider,
        IOptions<SecurityOptions> securityOptions,
        IOptions<ServerOptions> serverOptions,
        ILogger<AuthorizeController> logger)
    {
        _clientService = clientService;
        _sessionStore = sessionStore;
        _consentService = consentService;
        _codeStore = codeStore;
        _parStore = parStore;
        _rarService = rarService;
        _tenantProvider = tenantProvider;
        _securityOptions = securityOptions.Value;
        _serverOptions = serverOptions.Value;
        _logger = logger;
    }

    /// <summary>
    /// GET /connect/authorize — evaluates authorization request, returns JSON status.
    /// Supports PAR via request_uri parameter (RFC 9126).
    /// </summary>
    [HttpGet("authorize")]
    [Produces("application/json")]
    public async Task<IActionResult> Authorize(
        [FromQuery(Name = "request_uri")] string? requestUri,
        [FromQuery(Name = "response_type")] string? responseType,
        [FromQuery(Name = "client_id")] string? clientId,
        [FromQuery(Name = "redirect_uri")] string? redirectUri,
        [FromQuery] string? scope,
        [FromQuery] string? state,
        [FromQuery] string? nonce,
        [FromQuery(Name = "code_challenge")] string? codeChallenge,
        [FromQuery(Name = "code_challenge_method")] string? codeChallengeMethod,
        [FromQuery] string? prompt,
        [FromQuery(Name = "login_hint")] string? loginHint,
        [FromQuery(Name = "session_token")] string? sessionToken,
        [FromQuery(Name = "acr_values")] string? acrValues,
        [FromQuery(Name = "max_age")] int? maxAge,
        [FromQuery(Name = "authorization_details")] string? authorizationDetails,
        CancellationToken ct)
    {
        // RFC 9126 §3.1 — If request_uri is present, load PAR and use its parameters
        if (!string.IsNullOrWhiteSpace(requestUri))
        {
            PushedAuthorizationRequest? par = await _parStore.GetByRequestUriAsync(requestUri, ct);

            if (par is null)
            {
                return BadRequest(new
                {
                    error = "invalid_request",
                    error_description = "Invalid or expired request_uri."
                });
            }

            if (par.ExpiresAt <= DateTimeOffset.UtcNow)
            {
                return BadRequest(new
                {
                    error = "invalid_request",
                    error_description = "request_uri has expired."
                });
            }

            // Consume PAR (single-use enforcement)
            bool consumed = await _parStore.ConsumeAsync(requestUri, ct);
            if (!consumed)
            {
                return BadRequest(new
                {
                    error = "invalid_request",
                    error_description = "request_uri has already been used."
                });
            }

            // Deserialize parameters from PAR
            var parParameters = System.Text.Json.JsonSerializer.Deserialize<Dictionary<string, string>>(par.ParametersJson);
            if (parParameters is null)
            {
                _logger.LogError("Failed to deserialize PAR parameters");
                return BadRequest(new
                {
                    error = "server_error",
                    error_description = "Internal server error."
                });
            }

            // Override parameters with PAR values
            responseType = parParameters.GetValueOrDefault("response_type", responseType);
            clientId = parParameters.GetValueOrDefault("client_id", clientId);
            redirectUri = parParameters.GetValueOrDefault("redirect_uri", redirectUri);
            scope = parParameters.GetValueOrDefault("scope", scope);
            state = parParameters.GetValueOrDefault("state", state);
            nonce = parParameters.GetValueOrDefault("nonce", nonce);
            codeChallenge = parParameters.GetValueOrDefault("code_challenge", codeChallenge);
            codeChallengeMethod = parParameters.GetValueOrDefault("code_challenge_method", codeChallengeMethod);
            prompt = parParameters.GetValueOrDefault("prompt", prompt);
            loginHint = parParameters.GetValueOrDefault("login_hint", loginHint);
            acrValues = parParameters.GetValueOrDefault("acr_values", acrValues);

            if (parParameters.TryGetValue("max_age", out string? maxAgeStr) &&
                int.TryParse(maxAgeStr, out int parsedMaxAge))
            {
                maxAge = parsedMaxAge;
            }

            // RFC 9396: authorization_details from PAR
            authorizationDetails = parParameters.GetValueOrDefault("authorization_details", authorizationDetails);

            _logger.LogInformation("Loaded authorization parameters from PAR {RequestUri}", requestUri);
        }

        // Validate response_type
        if (string.IsNullOrWhiteSpace(responseType) || responseType != "code")
        {
            return BadRequest(new
            {
                error = "unsupported_response_type",
                error_description = "Only response_type=code is supported."
            });
        }

        // Validate client
        if (string.IsNullOrWhiteSpace(clientId))
        {
            return BadRequest(new
            {
                error = "invalid_request",
                error_description = "client_id is required."
            });
        }

        Client? client = await _clientService.FindByClientIdAsync(clientId, ct);
        if (client is null || !client.IsActive)
        {
            return BadRequest(new
            {
                error = "invalid_client",
                error_description = "Client not found or inactive."
            });
        }

        // Validate redirect_uri (exact string match)
        if (string.IsNullOrWhiteSpace(redirectUri))
        {
            if (client.RedirectUris.Count == 1)
            {
                redirectUri = client.RedirectUris[0].Uri;
            }
            else
            {
                return BadRequest(new
                {
                    error = "invalid_request",
                    error_description = "redirect_uri is required when multiple are registered."
                });
            }
        }

        bool validRedirectUri = client.RedirectUris.Any(r =>
            string.Equals(r.Uri, redirectUri, StringComparison.Ordinal));

        if (!validRedirectUri)
        {
            return BadRequest(new
            {
                error = "invalid_redirect_uri",
                error_description = "redirect_uri does not match any registered URI."
            });
        }

        // Validate PKCE (OAuth 2.1 compliance: enforce for all authorization code flows)
        bool requirePkce = _securityOptions.EnforcePkceForAllClients || client.RequirePkce;

        if (requirePkce && string.IsNullOrWhiteSpace(codeChallenge))
        {
            return BadRequest(new
            {
                error = "invalid_request",
                error_description = "code_challenge is required for authorization code flow (OAuth 2.1).",
                state
            });
        }

        codeChallengeMethod ??= "S256";

        // Parse and validate scopes
        IReadOnlyList<string> requestedScopes = scope?
            .Split(' ', StringSplitOptions.RemoveEmptyEntries) ?? [];

        var clientScopeNames = client.Scopes.Select(cs => cs.Scope?.Name ?? "").ToHashSet();

        var invalidScopes = requestedScopes
            .Where(s => !clientScopeNames.Contains(s))
            .ToList();

        if (invalidScopes.Count > 0)
        {
            return BadRequest(new
            {
                error = "invalid_scope",
                error_description = $"Invalid scope(s): {string.Join(", ", invalidScopes)}",
                state
            });
        }

        var grantedScopes = requestedScopes.Count > 0
            ? requestedScopes
            : clientScopeNames.ToList();

        // Resolve session: explicit token > SSO cookie
        Session? session = await ResolveSsoSessionAsync(sessionToken, ct);

        // Handle prompt parameter (OIDC Core §3.1.2.1)
        if (prompt == "login")
        {
            // Force re-authentication regardless of existing session
            session = null;
        }

        if (session is null)
        {
            if (prompt == "none")
            {
                // Silent auth failed — no valid session
                return Ok(new
                {
                    error = "login_required",
                    error_description = "User is not authenticated and prompt=none was requested.",
                    state
                });
            }

            return Ok(new
            {
                requires_login = true,
                client_name = client.ClientName,
                requested_scopes = grantedScopes,
                state
            });
        }

        // Check max_age: if authentication is too old, force re-authentication
        if (maxAge.HasValue)
        {
            TimeSpan authAge = DateTimeOffset.UtcNow - session.AuthenticatedAt;
            if (authAge.TotalSeconds > maxAge.Value)
            {
                if (prompt == "none")
                {
                    return Ok(new
                    {
                        error = "login_required",
                        error_description = $"Authentication is too old (max_age={maxAge} seconds).",
                        state
                    });
                }

                // Force re-authentication
                return Ok(new
                {
                    requires_login = true,
                    client_name = client.ClientName,
                    requested_scopes = grantedScopes,
                    state,
                    reason = "max_age_exceeded"
                });
            }
        }

        // Check consent
        bool hasConsent = await _consentService.HasConsentForScopesAsync(
            session.UserId, client.Id, grantedScopes, ct);

        if (!hasConsent)
        {
            if (prompt == "none")
            {
                return Ok(new
                {
                    error = "consent_required",
                    error_description = "User has not granted consent and prompt=none was requested.",
                    state
                });
            }

            if (prompt != "consent")
            {
                return Ok(new
                {
                    requires_consent = true,
                    client_name = client.ClientName,
                    requested_scopes = grantedScopes,
                    state
                });
            }

            // prompt=consent: fall through to return requires_consent
            return Ok(new
            {
                requires_consent = true,
                client_name = client.ClientName,
                requested_scopes = grantedScopes,
                state
            });
        }

        if (prompt == "consent")
        {
            // Force consent re-prompt even if already granted
            return Ok(new
            {
                requires_consent = true,
                client_name = client.ClientName,
                requested_scopes = grantedScopes,
                state
            });
        }

        // RFC 9396: Validate authorization_details if present
        List<AuthorizationDetailDto>? validatedRarDetails = null;
        if (!string.IsNullOrWhiteSpace(authorizationDetails))
        {
            try
            {
                List<AuthorizationDetailDto>? parsedDetails = JsonSerializer.Deserialize<List<AuthorizationDetailDto>>(
                    authorizationDetails, new JsonSerializerOptions { PropertyNameCaseInsensitive = true });

                if (parsedDetails is { Count: > 0 })
                {
                    RarValidationResult rarResult = await _rarService.ValidateAsync(parsedDetails, ct);
                    if (!rarResult.IsValid)
                    {
                        return BadRequest(new
                        {
                            error = "invalid_authorization_details",
                            error_description = string.Join("; ", rarResult.Errors),
                            state
                        });
                    }
                    validatedRarDetails = rarResult.ValidatedDetails;
                }
            }
            catch (JsonException)
            {
                return BadRequest(new
                {
                    error = "invalid_authorization_details",
                    error_description = "The authorization_details parameter is not valid JSON.",
                    state
                });
            }
        }

        // Issue authorization code
        string code = await IssueCodeAsync(
            client, session.UserId, grantedScopes, redirectUri,
            codeChallenge, codeChallengeMethod, nonce, session.AuthenticatedAt, ct);

        // RFC 9396: Store authorization details with the auth code
        if (validatedRarDetails is { Count: > 0 })
        {
            // Retrieve the auth code ID for association
            // The code store returns the plaintext code; we need the entity ID.
            // For now, store details by looking up the latest auth code for this client+user.
            await _rarService.StoreAsync(validatedRarDetails, authorizationCodeId: null, accessTokenJti: null, ct);
        }

        // Compute session_state for OIDC Session Management
        string sessionState = ComputeSessionState(clientId!, redirectUri, session.SessionToken);

        return Ok(new
        {
            code,
            state,
            redirect_uri = redirectUri,
            session_state = sessionState
        });
    }

    /// <summary>
    /// POST /connect/authorize — completes authorization after login + consent.
    /// </summary>
    [HttpPost("authorize")]
    [Produces("application/json")]
    public async Task<IActionResult> CompleteAuthorize(
        [FromBody] CompleteAuthorizeRequest request,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(request.SessionToken))
        {
            return BadRequest(new
            {
                error = "invalid_request",
                error_description = "session_token is required."
            });
        }

        // Validate session
        string sessionHash = Convert.ToHexString(
            SHA256.HashData(Encoding.UTF8.GetBytes(request.SessionToken)));
        Session? session = await _sessionStore.GetAsync(sessionHash, ct);

        if (session is null || !session.IsActive || session.ExpiresAt <= DateTimeOffset.UtcNow)
        {
            return Unauthorized(new
            {
                error = "invalid_session",
                error_description = "Session is invalid or expired."
            });
        }

        // Validate client
        Client? client = await _clientService.FindByClientIdAsync(request.ClientId, ct);
        if (client is null || !client.IsActive)
        {
            return BadRequest(new
            {
                error = "invalid_client",
                error_description = "Client not found or inactive."
            });
        }

        // Validate redirect_uri
        string redirectUri = request.RedirectUri ?? client.RedirectUris.FirstOrDefault()?.Uri ?? "";
        bool validRedirectUri = client.RedirectUris.Any(r =>
            string.Equals(r.Uri, redirectUri, StringComparison.Ordinal));

        if (!validRedirectUri)
        {
            return BadRequest(new
            {
                error = "invalid_redirect_uri",
                error_description = "redirect_uri does not match any registered URI."
            });
        }

        // Grant consent
        IReadOnlyList<string> grantedScopes = request.GrantedScopes ?? [];
        await _consentService.GrantConsentAsync(
            session.UserId, client.Id, grantedScopes, ct);

        // Issue code
        string code = await IssueCodeAsync(
            client, session.UserId, grantedScopes, redirectUri,
            request.CodeChallenge, request.CodeChallengeMethod ?? "S256",
            request.Nonce, session.AuthenticatedAt, ct);

        // Compute session_state for OIDC Session Management
        string sessionState = ComputeSessionState(request.ClientId, redirectUri, session.SessionToken);

        return Ok(new
        {
            code,
            state = request.State,
            redirect_uri = redirectUri,
            session_state = sessionState
        });
    }

    private async Task<string> IssueCodeAsync(
        Client client, Guid userId, IReadOnlyList<string> scopes,
        string redirectUri, string? codeChallenge, string? codeChallengeMethod,
        string? nonce, DateTimeOffset authTime, CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        var authCode = new AuthorizationCode
        {
            TenantId = tenantId,
            ClientId = client.Id,
            UserId = userId,
            Scopes = string.Join(" ", scopes),
            RedirectUri = redirectUri,
            CodeChallenge = codeChallenge,
            CodeChallengeMethod = codeChallengeMethod,
            Nonce = nonce,
            AuthTime = authTime,
            ExpiresAt = DateTimeOffset.UtcNow.AddSeconds(
                _securityOptions.AuthorizationCodeLifetimeSeconds)
        };

        return await _codeStore.CreateAsync(authCode, ct);
    }

    /// <summary>
    /// Resolves an SSO session from an explicit token or the SSO cookie.
    /// </summary>
    private async Task<Session?> ResolveSsoSessionAsync(string? sessionToken, CancellationToken ct)
    {
        // Prefer explicit session_token parameter
        string? token = sessionToken;

        // Fall back to SSO cookie
        if (string.IsNullOrWhiteSpace(token))
            token = Request.Cookies[SsoCookieName];

        if (string.IsNullOrWhiteSpace(token))
            return null;

        string sessionHash = Convert.ToHexString(
            SHA256.HashData(Encoding.UTF8.GetBytes(token)));

        Session? session = await _sessionStore.GetAsync(sessionHash, ct);

        if (session is null || !session.IsActive || session.ExpiresAt <= DateTimeOffset.UtcNow)
            return null;

        return session;
    }

    /// <summary>
    /// Computes the session_state value per OIDC Session Management §4.2.
    /// session_state = hash(client_id + " " + origin + " " + session_id + " " + salt) "." salt
    /// </summary>
    internal static string ComputeSessionState(string clientId, string redirectUri, string sessionId)
    {
        string origin = GetOrigin(redirectUri);
        string salt = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
        string input = $"{clientId} {origin} {sessionId} {salt}";
        string hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(input)));
        return $"{hash}.{salt}";
    }

    /// <summary>
    /// Extracts the origin (scheme + host + port) from a URI.
    /// </summary>
    private static string GetOrigin(string uriString)
    {
        if (Uri.TryCreate(uriString, UriKind.Absolute, out Uri? uri))
            return $"{uri.Scheme}://{uri.Authority}";

        return uriString;
    }
}

/// <summary>
/// Request DTO for completing authorization (POST /connect/authorize).
/// </summary>
public sealed record CompleteAuthorizeRequest
{
    public string SessionToken { get; init; } = string.Empty;
    public string ClientId { get; init; } = string.Empty;
    public string? RedirectUri { get; init; }
    public IReadOnlyList<string>? GrantedScopes { get; init; }
    public string? CodeChallenge { get; init; }
    public string? CodeChallengeMethod { get; init; }
    public string? Nonce { get; init; }
    public string? State { get; init; }
}
