using Gatekeeper.Server.Configuration;
using Microsoft.Extensions.Options;

namespace Gatekeeper.Server.Middleware;

/// <summary>
/// IP allowlist/denylist filtering middleware (Phase 4.46).
/// Blocks requests from denied IPs or allows only requests from allowed IPs.
/// </summary>
public sealed class IpFilteringMiddleware
{
    private readonly RequestDelegate _next;
    private readonly ILogger<IpFilteringMiddleware> _logger;

    public IpFilteringMiddleware(RequestDelegate next, ILogger<IpFilteringMiddleware> logger)
    {
        _next = next;
        _logger = logger;
    }

    public async Task InvokeAsync(HttpContext context, IOptions<SecurityOptions> options)
    {
        SecurityOptions securityOptions = options.Value;

        if (!securityOptions.EnableIpFiltering)
        {
            await _next(context);
            return;
        }

        string clientIp = GetClientIp(context);

        // Check denylist first (takes precedence)
        if (securityOptions.IpDenylist.Length > 0 && IsIpInList(clientIp, securityOptions.IpDenylist))
        {
            _logger.LogWarning("Blocked request from denied IP: {IpAddress}", clientIp);
            context.Response.StatusCode = StatusCodes.Status403Forbidden;
            await context.Response.WriteAsync("Access denied.");
            return;
        }

        // Check allowlist (if configured, only allow IPs in list)
        if (securityOptions.IpAllowlist.Length > 0 && !IsIpInList(clientIp, securityOptions.IpAllowlist))
        {
            _logger.LogWarning("Blocked request from non-allowlisted IP: {IpAddress}", clientIp);
            context.Response.StatusCode = StatusCodes.Status403Forbidden;
            await context.Response.WriteAsync("Access denied.");
            return;
        }

        await _next(context);
    }

    private static string GetClientIp(HttpContext context)
    {
        // Respect X-Forwarded-For when behind a reverse proxy
        string? forwarded = context.Request.Headers["X-Forwarded-For"].FirstOrDefault();
        if (!string.IsNullOrEmpty(forwarded))
        {
            int commaIndex = forwarded.IndexOf(',');
            return commaIndex > 0 ? forwarded[..commaIndex].Trim() : forwarded.Trim();
        }

        return context.Connection.RemoteIpAddress?.ToString() ?? "unknown";
    }

    private static bool IsIpInList(string clientIp, string[] ipList)
    {
        foreach (string ip in ipList)
        {
            // Support exact match and CIDR notation (basic implementation)
            if (ip.Equals(clientIp, StringComparison.OrdinalIgnoreCase))
                return true;

            // TODO: Add CIDR range matching for production use
        }

        return false;
    }
}
