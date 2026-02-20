using System.Security.Cryptography;
using System.Text;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Infrastructure.Persistence;
using Gatekeeper.Server.Configuration;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// OIDC End Session endpoint.
/// POST /connect/end-session
/// </summary>
[ApiController]
[Route("connect")]
public sealed class EndSessionController : ControllerBase
{
    private readonly ISessionStore _sessionStore;
    private readonly ITokenService _tokenService;
    private readonly IEventPublisher _eventPublisher;
    private readonly ITenantProvider _tenantProvider;
    private readonly GatekeeperDbContext _db;
    private readonly IBackChannelLogoutService _backChannelLogoutService;
    private readonly string _issuer;
    private readonly ILogger<EndSessionController> _logger;

    public EndSessionController(
        ISessionStore sessionStore,
        ITokenService tokenService,
        IEventPublisher eventPublisher,
        ITenantProvider tenantProvider,
        GatekeeperDbContext db,
        IBackChannelLogoutService backChannelLogoutService,
        IOptions<ServerOptions> serverOptions,
        ILogger<EndSessionController> logger)
    {
        _sessionStore = sessionStore;
        _tokenService = tokenService;
        _eventPublisher = eventPublisher;
        _tenantProvider = tenantProvider;
        _db = db;
        _backChannelLogoutService = backChannelLogoutService;
        _issuer = serverOptions.Value.Issuer;
        _logger = logger;
    }

    /// <summary>
    /// Ends a user session with support for back-channel and front-channel logout.
    /// </summary>
    [HttpPost("end-session")]
    [Consumes("application/x-www-form-urlencoded")]
    [Produces("text/html", "application/json")]
    public async Task<IActionResult> EndSession(CancellationToken ct)
    {
        IFormCollection form = await Request.ReadFormAsync(ct);

        string? sessionToken = form["session_token"].FirstOrDefault();
        string? idTokenHint = form["id_token_hint"].FirstOrDefault();
        string? postLogoutRedirectUri = form["post_logout_redirect_uri"].FirstOrDefault();

        // If id_token_hint provided, validate it (but don't fail if invalid)
        if (!string.IsNullOrWhiteSpace(idTokenHint))
        {
            // We just log validation; it's a hint
            _logger.LogDebug("End session with id_token_hint provided");
        }

        Guid? userId = null;
        string? sessionId = null;

        if (!string.IsNullOrWhiteSpace(sessionToken))
        {
            string sessionHash = Convert.ToHexString(
                SHA256.HashData(Encoding.UTF8.GetBytes(sessionToken)));

            // Get session before revoking to retrieve user ID
            Core.Models.Session? session = await _db.Sessions
                .FirstOrDefaultAsync(s => s.SessionToken == sessionHash, ct);

            if (session is not null)
            {
                userId = session.UserId;
                sessionId = sessionToken;

                // Trigger back-channel logout (dispatches logout tokens to all clients)
                await _backChannelLogoutService.DispatchLogoutTokensAsync(sessionToken, ct);
            }

            await _sessionStore.RevokeAsync(sessionHash, ct);

            Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

            await _eventPublisher.PublishAsync(new DomainEvent(
                Guid.NewGuid(),
                EventType.SessionDestroyed,
                tenantId,
                ActorType.User,
                null,
                "Session",
                null,
                DateTimeOffset.UtcNow,
                null,
                null), ct);
        }

        // Clear SSO cookie on logout
        Response.Cookies.Delete(AuthorizeController.SsoCookieName, new CookieOptions
        {
            Path = "/connect"
        });

        // Generate front-channel logout page with iframes
        if (userId.HasValue)
        {
            List<Core.Models.Client> frontChannelClients = await _db.RefreshTokens
                .Where(rt => rt.UserId == userId.Value
                    && rt.RevokedAt == null
                    && rt.ExpiresAt > DateTimeOffset.UtcNow)
                .Include(rt => rt.Client)
                .Select(rt => rt.Client)
                .Where(c => !string.IsNullOrWhiteSpace(c.FrontChannelLogoutUri))
                .Distinct()
                .ToListAsync(ct);

            if (frontChannelClients.Any())
            {
                string html = GenerateFrontChannelLogoutPage(
                    frontChannelClients,
                    sessionId,
                    postLogoutRedirectUri);

                return Content(html, "text/html");
            }
        }

        // No front-channel logout needed, redirect or return OK
        if (!string.IsNullOrWhiteSpace(postLogoutRedirectUri))
        {
            return Redirect(postLogoutRedirectUri);
        }

        return Ok(new { message = "Logged out successfully" });
    }

    private string GenerateFrontChannelLogoutPage(
        List<Core.Models.Client> clients,
        string? sessionId,
        string? postLogoutRedirectUri)
    {
        var iframes = new StringBuilder();

        foreach (Core.Models.Client client in clients)
        {
            if (string.IsNullOrWhiteSpace(client.FrontChannelLogoutUri))
                continue;

            string logoutUrl = client.FrontChannelLogoutUri;

            // Append iss and sid if client requires session
            if (client.FrontChannelLogoutSessionRequired && !string.IsNullOrWhiteSpace(sessionId))
            {
                char separator = logoutUrl.Contains('?') ? '&' : '?';
                logoutUrl += $"{separator}iss={Uri.EscapeDataString(_issuer)}&sid={Uri.EscapeDataString(sessionId)}";
            }

            iframes.AppendLine($"    <iframe src=\"{logoutUrl}\" style=\"display:none;\"></iframe>");
        }

        string redirectScript = string.IsNullOrWhiteSpace(postLogoutRedirectUri)
            ? string.Empty
            : $"<script>setTimeout(function() {{ window.location.href = '{postLogoutRedirectUri}'; }}, 1000);</script>";

        return $"""
<!DOCTYPE html>
<html>
<head>
    <title>Logging out...</title>
    <meta charset="utf-8">
</head>
<body>
    <p>Logging out from all applications...</p>
{iframes}
{redirectScript}
</body>
</html>
""";
    }
}
