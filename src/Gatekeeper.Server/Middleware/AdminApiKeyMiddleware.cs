using System.Security.Cryptography;
using System.Text;
using Gatekeeper.Server.Configuration;
using Microsoft.Extensions.Options;

namespace Gatekeeper.Server.Middleware;

/// <summary>
/// Phase 1 admin API authentication via Bootstrap API Key.
/// Validates X-Api-Key header against GATEKEEPER__Admin__BootstrapApiKey.
/// Only applies to /api/ prefixed routes.
/// </summary>
public sealed class AdminApiKeyMiddleware
{
    private readonly RequestDelegate _next;
    private readonly ILogger<AdminApiKeyMiddleware> _logger;

    public AdminApiKeyMiddleware(
        RequestDelegate next,
        ILogger<AdminApiKeyMiddleware> logger)
    {
        _next = next;
        _logger = logger;
    }

    public async Task InvokeAsync(HttpContext context, IOptions<AdminOptions> adminOptions)
    {
        bool isApiRoute = context.Request.Path.StartsWithSegments("/api");
        bool isScimRoute = context.Request.Path.StartsWithSegments("/scim");
        bool isGraphQlRoute = context.Request.Path.StartsWithSegments("/graphql");

        // Only protect /api/, /scim/, and /graphql routes, but exempt public endpoints that require no auth.
        if (!isApiRoute && !isScimRoute && !isGraphQlRoute)
        {
            await _next(context);
            return;
        }

        // Exempt public /api/ sub-paths
        if (isApiRoute
            && (context.Request.Path.StartsWithSegments("/api/v1/auth")
                || context.Request.Path.StartsWithSegments("/api/v1/locale")
                || context.Request.Path.StartsWithSegments("/api/v1/status")
                || context.Request.Path.StartsWithSegments("/api/v1/forms")
                || context.Request.Path.StartsWithSegments("/api/v1/pages")
                || context.Request.Path.StartsWithSegments("/api/v1/themes")
                || IsPublicClientBrandingRead(context)))
        {
            await _next(context);
            return;
        }

        // Exempt SCIM discovery endpoints (RFC 7644 section 4 — publicly accessible)
        if (isScimRoute && IsScimDiscoveryEndpoint(context))
        {
            await _next(context);
            return;
        }

        string configuredKey = adminOptions.Value.BootstrapApiKey;
        if (string.IsNullOrWhiteSpace(configuredKey))
        {
            _logger.LogWarning("Admin API key not configured — all admin requests will be rejected");
            context.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
            context.Response.ContentType = "application/problem+json";
            await context.Response.WriteAsJsonAsync(new
            {
                type = "https://httpstatuses.com/503",
                title = "Admin API not configured",
                status = 503,
                detail = "Bootstrap API key is not configured."
            });
            return;
        }

        if (!context.Request.Headers.TryGetValue("X-Api-Key", out var apiKeyHeader)
            || string.IsNullOrWhiteSpace(apiKeyHeader))
        {
            context.Response.StatusCode = StatusCodes.Status401Unauthorized;
            context.Response.ContentType = "application/problem+json";
            await context.Response.WriteAsJsonAsync(new
            {
                type = "https://httpstatuses.com/401",
                title = "Unauthorized",
                status = 401,
                detail = "X-Api-Key header is required."
            });
            return;
        }

        // Constant-time comparison to prevent timing attacks.
        byte[] providedBytes = Encoding.UTF8.GetBytes(apiKeyHeader.ToString());
        byte[] configuredBytes = Encoding.UTF8.GetBytes(configuredKey);

        if (!CryptographicOperations.FixedTimeEquals(providedBytes, configuredBytes))
        {
            _logger.LogInformation("Admin API key validation failed");
            context.Response.StatusCode = StatusCodes.Status403Forbidden;
            context.Response.ContentType = "application/problem+json";
            await context.Response.WriteAsJsonAsync(new
            {
                type = "https://httpstatuses.com/403",
                title = "Forbidden",
                status = 403,
                detail = "Invalid API key."
            });
            return;
        }

        await _next(context);
    }

    /// <summary>
    /// Returns true when the request is a public (GET) read of client branding.
    /// Path pattern: /api/v1/clients/{guid}/branding
    /// </summary>
    private static bool IsPublicClientBrandingRead(HttpContext context)
    {
        if (!HttpMethods.IsGet(context.Request.Method))
            return false;

        string path = context.Request.Path.Value ?? string.Empty;
        return path.StartsWith("/api/v1/clients/", StringComparison.OrdinalIgnoreCase)
               && path.EndsWith("/branding", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Returns true when the request targets a SCIM discovery endpoint.
    /// These are publicly accessible per RFC 7644 section 4.
    /// </summary>
    private static bool IsScimDiscoveryEndpoint(HttpContext context)
    {
        if (!HttpMethods.IsGet(context.Request.Method))
            return false;

        return context.Request.Path.StartsWithSegments("/scim/v2/ServiceProviderConfig")
            || context.Request.Path.StartsWithSegments("/scim/v2/Schemas")
            || context.Request.Path.StartsWithSegments("/scim/v2/ResourceTypes");
    }
}
