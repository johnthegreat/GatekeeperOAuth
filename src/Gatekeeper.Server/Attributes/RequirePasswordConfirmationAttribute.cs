using System.Security.Cryptography;
using System.Text;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Server.Configuration;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Filters;
using Microsoft.Extensions.Options;

namespace Gatekeeper.Server.Attributes;

/// <summary>
/// Requires that the user has recently confirmed their password (within configured time window).
/// Apply to sensitive endpoints like account deletion, email change, session revocation, etc.
/// </summary>
[AttributeUsage(AttributeTargets.Method | AttributeTargets.Class, AllowMultiple = false)]
public sealed class RequirePasswordConfirmationAttribute : Attribute, IAsyncActionFilter
{
    public async Task OnActionExecutionAsync(ActionExecutingContext context, ActionExecutionDelegate next)
    {
        // Get required services
        ISessionStore? sessionStore = context.HttpContext.RequestServices.GetService<ISessionStore>();
        IOptions<SecurityOptions>? securityOptions = context.HttpContext.RequestServices.GetService<IOptions<SecurityOptions>>();

        if (sessionStore is null || securityOptions is null)
        {
            context.Result = new StatusCodeResult(StatusCodes.Status500InternalServerError);
            return;
        }

        // Extract session token from header
        if (!context.HttpContext.Request.Headers.TryGetValue("X-Session-Token", out var sessionTokenValues))
        {
            context.Result = new UnauthorizedObjectResult(new
            {
                error = "invalid_session",
                error_description = "Session token is required."
            });
            return;
        }

        string? sessionToken = sessionTokenValues.FirstOrDefault();
        if (string.IsNullOrWhiteSpace(sessionToken))
        {
            context.Result = new UnauthorizedObjectResult(new
            {
                error = "invalid_session",
                error_description = "Session token is required."
            });
            return;
        }

        // Validate session
        string sessionHash = Convert.ToHexString(
            SHA256.HashData(Encoding.UTF8.GetBytes(sessionToken)));

        Session? session = await sessionStore.GetAsync(sessionHash, context.HttpContext.RequestAborted);
        if (session is null || !session.IsActive || session.ExpiresAt <= DateTimeOffset.UtcNow)
        {
            context.Result = new UnauthorizedObjectResult(new
            {
                error = "invalid_session",
                error_description = "Invalid or expired session."
            });
            return;
        }

        // Check password confirmation recency
        int requiredMinutes = securityOptions.Value.PasswordConfirmationRequiredMinutes;
        if (requiredMinutes <= 0)
        {
            // Password confirmation disabled — proceed
            await next();
            return;
        }

        if (!session.PasswordConfirmedAt.HasValue)
        {
            context.Result = new UnauthorizedObjectResult(new
            {
                error = "password_confirmation_required",
                error_description = "This action requires recent password confirmation.",
                confirm_password_url = "/api/v1/auth/confirm-password"
            });
            return;
        }

        TimeSpan timeSinceConfirmation = DateTimeOffset.UtcNow - session.PasswordConfirmedAt.Value;
        if (timeSinceConfirmation.TotalMinutes > requiredMinutes)
        {
            context.Result = new UnauthorizedObjectResult(new
            {
                error = "password_confirmation_expired",
                error_description = $"Password confirmation expired. Please re-confirm (required within {requiredMinutes} minutes).",
                confirm_password_url = "/api/v1/auth/confirm-password",
                confirmed_at = session.PasswordConfirmedAt,
                expired_since_minutes = (int)timeSinceConfirmation.TotalMinutes
            });
            return;
        }

        // Password confirmation is valid — proceed
        await next();
    }
}
