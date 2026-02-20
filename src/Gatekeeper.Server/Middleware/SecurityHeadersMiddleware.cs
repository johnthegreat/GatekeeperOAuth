namespace Gatekeeper.Server.Middleware;

/// <summary>
/// Adds security-relevant HTTP response headers per OWASP recommendations.
/// Registered early in the pipeline so all responses include these headers.
/// </summary>
public sealed class SecurityHeadersMiddleware
{
    private readonly RequestDelegate _next;
    private readonly bool _isDevelopment;

    public SecurityHeadersMiddleware(RequestDelegate next, IWebHostEnvironment env)
    {
        _next = next;
        _isDevelopment = env.IsDevelopment();
    }

    public async Task InvokeAsync(HttpContext context)
    {
        context.Response.OnStarting(() =>
        {
            IHeaderDictionary headers = context.Response.Headers;

            // HSTS — only in non-development (browser caches this).
            if (!_isDevelopment)
                headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains";

            headers["X-Content-Type-Options"] = "nosniff";
            headers["X-Frame-Options"] = "DENY";
            headers["X-XSS-Protection"] = "1; mode=block";
            headers["Referrer-Policy"] = "strict-origin-when-cross-origin";
            headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()";

            // Phase 4.47: Additional modern security headers
            headers["Cross-Origin-Opener-Policy"] = "same-origin";
            headers["Cross-Origin-Embedder-Policy"] = "require-corp";
            headers["Cross-Origin-Resource-Policy"] = "same-origin";

            // CSP only on HTML responses; skip for JSON API responses.
            string? contentType = context.Response.ContentType;
            if (contentType is null || contentType.Contains("html", StringComparison.OrdinalIgnoreCase))
                headers["Content-Security-Policy"] = "default-src 'self'";

            return Task.CompletedTask;
        });

        await _next(context);
    }
}
