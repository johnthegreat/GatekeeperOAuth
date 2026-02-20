using System.Security.Cryptography;
using System.Text;
using Gatekeeper.Core.Interfaces;

namespace Gatekeeper.Server.Middleware;

/// <summary>
/// Validates CSRF tokens on state-changing requests (POST/PUT/DELETE/PATCH).
/// Exempt paths: /connect/token (client-authenticated).
/// Injects a new CSRF token into responses via X-CSRF-Token header.
/// </summary>
public sealed class CsrfValidationMiddleware
{
    public const string HeaderName = "X-CSRF-Token";
    public const string FormFieldName = "_csrf_token";

    private static readonly HashSet<string> StateMethods = new(StringComparer.OrdinalIgnoreCase)
    {
        "POST", "PUT", "DELETE", "PATCH"
    };

    private static readonly HashSet<string> ExemptPaths = new(StringComparer.OrdinalIgnoreCase)
    {
        "/connect/token",
        "/connect/end-session"
    };

    private static readonly string[] ExemptPrefixes =
    [
        "/api/v1/auth/",
        "/api/v1/forms/",  // Public form render/submit — JSON API, no browser CSRF risk
        "/api/v1/pages/",  // Public page rendering — returns HTML, no state mutation
        "/api/v1/themes/", // Public theme/CSS endpoints — JSON API, no browser CSRF risk
        "/connect/register",
        "/scim/"  // SCIM 2.0 provisioning — server-to-server, no browser CSRF risk
    ];

    private readonly RequestDelegate _next;
    private readonly ILogger<CsrfValidationMiddleware> _logger;

    public CsrfValidationMiddleware(RequestDelegate next, ILogger<CsrfValidationMiddleware> logger)
    {
        _next = next;
        _logger = logger;
    }

    public async Task InvokeAsync(HttpContext context, ICsrfTokenProvider csrfProvider)
    {
        string method = context.Request.Method;
        string path = context.Request.Path.Value ?? "/";
        string bindingKey = ComputeBindingKey(context);

        // Validate on state-changing methods, unless exempt.
        if (StateMethods.Contains(method) && !IsExempt(path))
        {
            string? token = context.Request.Headers[HeaderName].FirstOrDefault();

            // Fall back to form body field.
            if (string.IsNullOrEmpty(token) && context.Request.HasFormContentType)
            {
                IFormCollection form = await context.Request.ReadFormAsync(context.RequestAborted);
                token = form[FormFieldName].FirstOrDefault();
            }

            if (string.IsNullOrEmpty(token))
            {
                _logger.LogWarning(
                    "CSRF token missing on {Method} {Path} from {IpAddress}",
                    method, path, context.Connection.RemoteIpAddress);

                context.Response.StatusCode = StatusCodes.Status403Forbidden;
                return;
            }

            bool valid = await csrfProvider.ValidateTokenAsync(token, bindingKey, context.RequestAborted);
            if (!valid)
            {
                _logger.LogWarning(
                    "CSRF token validation failed on {Method} {Path} from {IpAddress}",
                    method, path, context.Connection.RemoteIpAddress);

                context.Response.StatusCode = StatusCodes.Status403Forbidden;
                return;
            }
        }

        // Issue a fresh CSRF token in every response.
        string newToken = await csrfProvider.GenerateTokenAsync(bindingKey, context.RequestAborted);
        context.Response.OnStarting(() =>
        {
            context.Response.Headers[HeaderName] = newToken;
            return Task.CompletedTask;
        });

        await _next(context);
    }

    private static bool IsExempt(string path)
    {
        foreach (string exempt in ExemptPaths)
        {
            if (path.Equals(exempt, StringComparison.OrdinalIgnoreCase))
                return true;
        }

        foreach (string prefix in ExemptPrefixes)
        {
            if (path.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                return true;
        }

        return false;
    }

    private static string ComputeBindingKey(HttpContext context)
    {
        string ip = context.Connection.RemoteIpAddress?.ToString() ?? "unknown";
        string ua = context.Request.Headers.UserAgent.FirstOrDefault() ?? "unknown";

        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes($"{ip}:{ua}"));
        return Convert.ToHexString(hash);
    }
}
