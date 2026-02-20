using System.Net.Http.Headers;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Infrastructure.Configuration;
using Microsoft.Extensions.Options;

namespace Gatekeeper.Server.Middleware;

/// <summary>
/// Middleware that handles Kerberos/SPNEGO transparent SSO via the HTTP Negotiate protocol.
/// Intercepts requests on protected paths, challenges with WWW-Authenticate: Negotiate,
/// and validates SPNEGO tokens from the Authorization header.
/// </summary>
public sealed class KerberosMiddleware
{
    private readonly RequestDelegate _next;
    private readonly ILogger<KerberosMiddleware> _logger;

    public KerberosMiddleware(RequestDelegate next, ILogger<KerberosMiddleware> logger)
    {
        _next = next;
        _logger = logger;
    }

    public async Task InvokeAsync(
        HttpContext context,
        IOptions<KerberosOptions> options,
        IKerberosAuthService kerberosService,
        ITenantProvider tenantProvider)
    {
        KerberosOptions opts = options.Value;
        if (!opts.Enabled)
        {
            await _next(context);
            return;
        }

        // Only apply to configured protected paths
        string path = context.Request.Path.Value ?? "";
        bool isProtected = opts.ProtectedPaths.Count == 0 ||
                          opts.ProtectedPaths.Any(p => path.StartsWith(p, StringComparison.OrdinalIgnoreCase));

        if (!isProtected)
        {
            await _next(context);
            return;
        }

        // Check for Negotiate authorization header
        string? authHeader = context.Request.Headers.Authorization;
        if (string.IsNullOrEmpty(authHeader) || !authHeader.StartsWith("Negotiate ", StringComparison.OrdinalIgnoreCase))
        {
            // Challenge the client
            context.Response.Headers["WWW-Authenticate"] = "Negotiate";
            context.Response.StatusCode = StatusCodes.Status401Unauthorized;
            return;
        }

        // Extract the SPNEGO token
        string tokenBase64 = authHeader["Negotiate ".Length..];
        byte[] spnegoToken;
        try
        {
            spnegoToken = Convert.FromBase64String(tokenBase64);
        }
        catch (FormatException)
        {
            context.Response.StatusCode = StatusCodes.Status400BadRequest;
            return;
        }

        Guid tenantId = tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        KerberosAuthResult result = await kerberosService.AuthenticateAsync(tenantId, spnegoToken, context.RequestAborted);

        if (!result.Success)
        {
            _logger.LogWarning("Kerberos authentication failed: {Error}", result.Error);
            context.Response.Headers["WWW-Authenticate"] = "Negotiate";
            context.Response.StatusCode = StatusCodes.Status401Unauthorized;
            return;
        }

        // Send response token if available (mutual authentication)
        if (result.ResponseToken is { Length: > 0 })
        {
            context.Response.Headers["WWW-Authenticate"] = $"Negotiate {Convert.ToBase64String(result.ResponseToken)}";
        }

        // Map principal to user
        Guid? userId = await kerberosService.MapPrincipalToUserAsync(tenantId, result.Principal!, context.RequestAborted);
        if (userId is null)
        {
            context.Response.StatusCode = StatusCodes.Status403Forbidden;
            return;
        }

        // Store auth info for downstream consumption
        context.Items["KerberosPrincipal"] = result.Principal;
        context.Items["KerberosRealm"] = result.Realm;
        context.Items["AuthenticatedUserId"] = userId.Value;

        await _next(context);
    }
}
