using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models.Dtos;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Hooks;

/// <summary>
/// Executes pre/post hooks around authentication flow steps.
/// Wraps the actual auth flow logic with hook trigger calls for
/// <c>PRE_AUTHORIZE</c>, <c>POST_AUTHORIZE</c>, <c>PRE_TOKEN_ISSUE</c>,
/// <c>POST_TOKEN_ISSUE</c>, <c>PRE_CONSENT</c>, and <c>POST_CONSENT</c> events.
/// </summary>
public sealed class AuthFlowHookPipeline
{
    private readonly IHookTriggerService _hookTriggerService;
    private readonly ILogger<AuthFlowHookPipeline> _logger;

    /// <summary>
    /// Initializes a new instance of <see cref="AuthFlowHookPipeline"/>.
    /// </summary>
    /// <param name="hookTriggerService">Service for triggering hooks based on event types.</param>
    /// <param name="logger">Logger instance.</param>
    public AuthFlowHookPipeline(
        IHookTriggerService hookTriggerService,
        ILogger<AuthFlowHookPipeline> logger)
    {
        _hookTriggerService = hookTriggerService;
        _logger = logger;
    }

    /// <summary>
    /// Executes pre-authorize hooks before the authorization code flow begins.
    /// </summary>
    /// <param name="context">The auth flow context containing user, client, and scope information.</param>
    /// <param name="ct">Cancellation token.</param>
    public async Task ExecutePreAuthorizeAsync(AuthFlowContext context, CancellationToken ct)
    {
        _logger.LogDebug("Executing pre-authorize hooks for client {ClientId}", context.ClientId);
        await _hookTriggerService.TriggerHooksAsync(EventType.PreAuthorize, BuildContextData(context, "pre_authorize"), ct);
    }

    /// <summary>
    /// Executes post-authorize hooks after an authorization code has been issued.
    /// </summary>
    /// <param name="context">The auth flow context containing user, client, and scope information.</param>
    /// <param name="authorizationCode">The issued authorization code (hashed, not plaintext).</param>
    /// <param name="ct">Cancellation token.</param>
    public async Task ExecutePostAuthorizeAsync(AuthFlowContext context, string? authorizationCode, CancellationToken ct)
    {
        _logger.LogDebug("Executing post-authorize hooks for client {ClientId}", context.ClientId);
        Dictionary<string, object?> data = BuildContextData(context, "post_authorize");
        data["authorization_code_issued"] = authorizationCode is not null;
        await _hookTriggerService.TriggerHooksAsync(EventType.PostAuthorize, data, ct);
    }

    /// <summary>
    /// Executes pre-token-issue hooks before access/refresh tokens are minted.
    /// </summary>
    /// <param name="context">The auth flow context containing user, client, and scope information.</param>
    /// <param name="grantType">The OAuth grant type being used.</param>
    /// <param name="ct">Cancellation token.</param>
    public async Task ExecutePreTokenIssueAsync(AuthFlowContext context, string grantType, CancellationToken ct)
    {
        _logger.LogDebug("Executing pre-token-issue hooks for client {ClientId}, grant {GrantType}", context.ClientId, grantType);
        Dictionary<string, object?> data = BuildContextData(context, "pre_token_issue");
        data["grant_type"] = grantType;
        await _hookTriggerService.TriggerHooksAsync(EventType.PreTokenIssue, data, ct);
    }

    /// <summary>
    /// Executes post-token-issue hooks after tokens have been issued.
    /// </summary>
    /// <param name="context">The auth flow context containing user, client, and scope information.</param>
    /// <param name="grantType">The OAuth grant type that was used.</param>
    /// <param name="ct">Cancellation token.</param>
    public async Task ExecutePostTokenIssueAsync(AuthFlowContext context, string grantType, CancellationToken ct)
    {
        _logger.LogDebug("Executing post-token-issue hooks for client {ClientId}, grant {GrantType}", context.ClientId, grantType);
        Dictionary<string, object?> data = BuildContextData(context, "post_token_issue");
        data["grant_type"] = grantType;
        await _hookTriggerService.TriggerHooksAsync(EventType.PostTokenIssue, data, ct);
    }

    /// <summary>
    /// Executes pre-consent hooks before user consent is recorded.
    /// </summary>
    /// <param name="context">The auth flow context containing user, client, and scope information.</param>
    /// <param name="ct">Cancellation token.</param>
    public async Task ExecutePreConsentAsync(AuthFlowContext context, CancellationToken ct)
    {
        _logger.LogDebug("Executing pre-consent hooks for client {ClientId}", context.ClientId);
        await _hookTriggerService.TriggerHooksAsync(EventType.PreConsent, BuildContextData(context, "pre_consent"), ct);
    }

    /// <summary>
    /// Executes post-consent hooks after user consent has been recorded.
    /// </summary>
    /// <param name="context">The auth flow context containing user, client, and scope information.</param>
    /// <param name="consentGranted">Whether the user granted or denied consent.</param>
    /// <param name="ct">Cancellation token.</param>
    public async Task ExecutePostConsentAsync(AuthFlowContext context, bool consentGranted, CancellationToken ct)
    {
        _logger.LogDebug("Executing post-consent hooks for client {ClientId}", context.ClientId);
        Dictionary<string, object?> data = BuildContextData(context, "post_consent");
        data["consent_granted"] = consentGranted;
        await _hookTriggerService.TriggerHooksAsync(EventType.PostConsent, data, ct);
    }

    /// <summary>
    /// Executes pre-registration hooks before a new user account is created.
    /// </summary>
    /// <param name="email">The email address being registered.</param>
    /// <param name="ct">Cancellation token.</param>
    public async Task ExecutePreRegistrationAsync(string email, CancellationToken ct)
    {
        _logger.LogDebug("Executing pre-registration hooks for email registration");
        var data = new Dictionary<string, object?>
        {
            ["step"] = "pre_registration",
            ["email"] = email
        };
        await _hookTriggerService.TriggerHooksAsync(EventType.PreRegistration, data, ct);
    }

    /// <summary>
    /// Executes post-login hooks after a user successfully logs in.
    /// </summary>
    /// <param name="userId">The ID of the user who logged in.</param>
    /// <param name="clientId">The client ID used for the login.</param>
    /// <param name="ct">Cancellation token.</param>
    public async Task ExecutePostLoginAsync(Guid userId, string clientId, CancellationToken ct)
    {
        _logger.LogDebug("Executing post-login hooks for user {UserId}", userId);
        var data = new Dictionary<string, object?>
        {
            ["step"] = "post_login",
            ["user_id"] = userId.ToString(),
            ["client_id"] = clientId
        };
        await _hookTriggerService.TriggerHooksAsync(EventType.PostLogin, data, ct);
    }

    /// <summary>
    /// Builds a standard data dictionary from the auth flow context.
    /// </summary>
    private static Dictionary<string, object?> BuildContextData(AuthFlowContext context, string step)
    {
        return new Dictionary<string, object?>
        {
            ["step"] = step,
            ["user_id"] = context.UserId?.ToString(),
            ["client_id"] = context.ClientId,
            ["scopes"] = string.Join(" ", context.Scopes)
        };
    }
}
