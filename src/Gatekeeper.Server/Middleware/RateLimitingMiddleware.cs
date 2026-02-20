using Gatekeeper.Core.Interfaces;
using Gatekeeper.Server.Configuration;
using Microsoft.Extensions.Options;

namespace Gatekeeper.Server.Middleware;

/// <summary>
/// Rate limiting middleware with two tiers: global (per IP) and auth-endpoint (stricter).
/// Returns 429 Too Many Requests with Retry-After header when limit exceeded.
/// </summary>
public sealed class RateLimitingMiddleware
{
    private static readonly TimeSpan Window = TimeSpan.FromMinutes(1);

    private static readonly HashSet<string> AuthPaths = new(StringComparer.OrdinalIgnoreCase)
    {
        "/connect/token",
        "/connect/revoke",
        "/connect/introspect",
        "/api/v1/auth/login",
        "/api/v1/auth/register",
        "/api/v1/auth/reset-password"
    };

    private readonly RequestDelegate _next;
    private readonly ILogger<RateLimitingMiddleware> _logger;

    public RateLimitingMiddleware(RequestDelegate next, ILogger<RateLimitingMiddleware> logger)
    {
        _next = next;
        _logger = logger;
    }

    public async Task InvokeAsync(
        HttpContext context,
        IRateLimitStore rateLimitStore,
        IOptions<RateLimitingOptions> options)
    {
        string ip = GetClientIp(context);
        string path = context.Request.Path.Value ?? "/";

        bool isAuthEndpoint = IsAuthEndpoint(path);
        int maxRequests = isAuthEndpoint
            ? options.Value.AuthEndpointRequestsPerMinute
            : options.Value.RequestsPerMinute;

        string key = isAuthEndpoint ? $"auth:{ip}" : $"global:{ip}";

        bool isLimited = await rateLimitStore.IsRateLimitedAsync(key, maxRequests, Window, context.RequestAborted);
        if (isLimited)
        {
            _logger.LogWarning(
                "Rate limit exceeded for {IpAddress} on {Path} ({Tier} tier, limit {Limit}/min)",
                ip, path, isAuthEndpoint ? "auth" : "global", maxRequests);

            context.Response.StatusCode = StatusCodes.Status429TooManyRequests;
            context.Response.Headers.RetryAfter = "60";
            return;
        }

        await rateLimitStore.IncrementAsync(key, Window, context.RequestAborted);

        await _next(context);
    }

    private static bool IsAuthEndpoint(string path)
    {
        foreach (string authPath in AuthPaths)
        {
            if (path.StartsWith(authPath, StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    private static string GetClientIp(HttpContext context)
    {
        // Respect X-Forwarded-For when behind a reverse proxy.
        string? forwarded = context.Request.Headers["X-Forwarded-For"].FirstOrDefault();
        if (!string.IsNullOrEmpty(forwarded))
        {
            // Take the first IP (client IP) from the chain.
            int commaIndex = forwarded.IndexOf(',');
            return commaIndex > 0 ? forwarded[..commaIndex].Trim() : forwarded.Trim();
        }

        return context.Connection.RemoteIpAddress?.ToString() ?? "unknown";
    }
}
