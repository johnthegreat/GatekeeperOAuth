using System.Text.Json;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Server.Attributes;
using Microsoft.AspNetCore.Mvc;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// OpenID Connect Client-Initiated Backchannel Authentication (CIBA) endpoint.
/// POST /connect/ciba — initiates a backchannel authentication request.
/// </summary>
[FeatureGate(FeatureGateKeys.Ciba)]
[ApiController]
[Route("connect")]
public sealed class CibaController : ControllerBase
{
    private readonly ICibaService _cibaService;
    private readonly IEnumerable<IClientAuthenticator> _clientAuthenticators;
    private readonly ILogger<CibaController> _logger;

    public CibaController(
        ICibaService cibaService,
        IEnumerable<IClientAuthenticator> clientAuthenticators,
        ILogger<CibaController> logger)
    {
        _cibaService = cibaService;
        _clientAuthenticators = clientAuthenticators;
        _logger = logger;
    }

    /// <summary>
    /// CIBA Backchannel Authentication endpoint (OIDC CIBA Core 1.0 §7).
    /// Accepts an authentication request from a confidential client and returns
    /// an auth_req_id for subsequent token exchange.
    /// </summary>
    [HttpPost("ciba")]
    [Consumes("application/x-www-form-urlencoded")]
    [Produces("application/json")]
    public async Task<IActionResult> BackchannelAuthentication(CancellationToken ct)
    {
        IFormCollection form = await Request.ReadFormAsync(ct);
        var formDict = FormToDictionary(form);

        // CIBA requires confidential client authentication.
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
            _logger.LogInformation("Client authentication failed for CIBA request");
            return Unauthorized(new
            {
                error = "invalid_client",
                error_description = "Client authentication failed."
            });
        }

        // Validate that at least one user hint is provided (CIBA Core §7.1).
        formDict.TryGetValue("login_hint", out string? loginHint);
        formDict.TryGetValue("login_hint_token", out string? loginHintToken);
        formDict.TryGetValue("id_token_hint", out string? idTokenHint);

        if (string.IsNullOrWhiteSpace(loginHint) &&
            string.IsNullOrWhiteSpace(loginHintToken) &&
            string.IsNullOrWhiteSpace(idTokenHint))
        {
            return BadRequest(new
            {
                error = "invalid_request",
                error_description = "One of login_hint, login_hint_token, or id_token_hint is required."
            });
        }

        // Parse scope (required, must include openid).
        formDict.TryGetValue("scope", out string? scope);
        if (string.IsNullOrWhiteSpace(scope))
        {
            return BadRequest(new
            {
                error = "invalid_request",
                error_description = "The 'scope' parameter is required."
            });
        }

        // Build the CIBA authentication request DTO.
        int? requestedExpiry = null;
        if (formDict.TryGetValue("requested_expiry", out string? expiryStr) &&
            int.TryParse(expiryStr, out int parsedExpiry))
        {
            requestedExpiry = parsedExpiry;
        }

        formDict.TryGetValue("binding_message", out string? bindingMessage);
        formDict.TryGetValue("user_code", out string? userCode);
        formDict.TryGetValue("client_notification_token", out string? clientNotificationToken);
        formDict.TryGetValue("acr_values", out string? acrValues);

        var request = new CibaAuthenticationRequest
        {
            Scope = scope,
            LoginHint = loginHint,
            LoginHintToken = loginHintToken,
            IdTokenHint = idTokenHint,
            BindingMessage = bindingMessage,
            UserCode = userCode,
            ClientNotificationToken = clientNotificationToken,
            AcrValues = acrValues,
            RequestedExpiry = requestedExpiry
        };

        try
        {
            CibaAuthenticationResponse response = await _cibaService.InitiateAsync(
                authenticatedClient.ClientId, request, ct);

            _logger.LogInformation(
                "CIBA request initiated for client {ClientId}, auth_req_id issued, expires in {ExpiresIn}s",
                authenticatedClient.OAuthClientId, response.ExpiresIn);

            return Ok(response);
        }
        catch (InvalidOperationException ex)
        {
            _logger.LogInformation(
                "CIBA request rejected for client {ClientId}: {Reason}",
                authenticatedClient.OAuthClientId, ex.Message);

            return BadRequest(new
            {
                error = "invalid_request",
                error_description = ex.Message
            });
        }
    }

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
