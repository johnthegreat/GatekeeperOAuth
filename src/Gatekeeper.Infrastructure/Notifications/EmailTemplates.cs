namespace Gatekeeper.Infrastructure.Notifications;

/// <summary>
/// Static email template factory. Uses simple HTML templates
/// with placeholder rendering (no user input interpolation for security).
/// </summary>
public static class EmailTemplates
{
    /// <summary>
    /// Email verification template.
    /// </summary>
    public static (string Subject, string Body) VerificationEmail(
        string displayName, string verificationUrl)
    {
        string subject = "Verify your email address";
        string body = $"""
            <html>
            <body>
            <h2>Welcome to Gatekeeper</h2>
            <p>Hi {System.Net.WebUtility.HtmlEncode(displayName)},</p>
            <p>Please verify your email address by clicking the link below:</p>
            <p><a href="{System.Net.WebUtility.HtmlEncode(verificationUrl)}">Verify Email</a></p>
            <p>This link will expire in 24 hours.</p>
            <p>If you did not create an account, you can safely ignore this email.</p>
            </body>
            </html>
            """;
        return (subject, body);
    }

    /// <summary>
    /// Password reset template.
    /// </summary>
    public static (string Subject, string Body) PasswordResetEmail(
        string displayName, string resetUrl)
    {
        string subject = "Reset your password";
        string body = $"""
            <html>
            <body>
            <h2>Password Reset Request</h2>
            <p>Hi {System.Net.WebUtility.HtmlEncode(displayName)},</p>
            <p>A password reset was requested for your account. Click the link below to reset your password:</p>
            <p><a href="{System.Net.WebUtility.HtmlEncode(resetUrl)}">Reset Password</a></p>
            <p>This link will expire in 60 minutes.</p>
            <p>If you did not request a password reset, you can safely ignore this email.</p>
            </body>
            </html>
            """;
        return (subject, body);
    }

    /// <summary>
    /// MFA enabled warning template.
    /// </summary>
    public static (string Subject, string Body) MfaWarningEmail(string displayName)
    {
        string subject = "Multi-factor authentication enabled";
        string body = $"""
            <html>
            <body>
            <h2>MFA Enabled</h2>
            <p>Hi {System.Net.WebUtility.HtmlEncode(displayName)},</p>
            <p>Multi-factor authentication has been enabled on your account.</p>
            <p>If you did not make this change, please contact your administrator immediately.</p>
            </body>
            </html>
            """;
        return (subject, body);
    }

    /// <summary>
    /// Account lockout notification template.
    /// </summary>
    public static (string Subject, string Body) LockoutEmail(string displayName)
    {
        string subject = "Account locked";
        string body = $"""
            <html>
            <body>
            <h2>Account Locked</h2>
            <p>Hi {System.Net.WebUtility.HtmlEncode(displayName)},</p>
            <p>Your account has been temporarily locked due to multiple failed login attempts.</p>
            <p>Please wait and try again later, or contact your administrator if you need immediate access.</p>
            </body>
            </html>
            """;
        return (subject, body);
    }

    /// <summary>
    /// Magic link passwordless login template.
    /// </summary>
    public static (string Subject, string Body) MagicLinkEmail(
        string displayName, string magicLinkUrl)
    {
        string subject = "Sign in to Gatekeeper";
        string body = $"""
            <html>
            <body>
            <h2>Sign In Request</h2>
            <p>Hi {System.Net.WebUtility.HtmlEncode(displayName)},</p>
            <p>Click the link below to sign in to your account:</p>
            <p><a href="{System.Net.WebUtility.HtmlEncode(magicLinkUrl)}">Sign In</a></p>
            <p>This link will expire in 15 minutes and can only be used once.</p>
            <p>If you did not request this, you can safely ignore this email.</p>
            </body>
            </html>
            """;
        return (subject, body);
    }

    /// <summary>
    /// Email OTP passwordless login template.
    /// </summary>
    public static (string Subject, string Body) EmailOtpEmail(
        string displayName, string otpCode)
    {
        string subject = "Your verification code";
        string body = $"""
            <html>
            <body>
            <h2>Verification Code</h2>
            <p>Hi {System.Net.WebUtility.HtmlEncode(displayName)},</p>
            <p>Your verification code is:</p>
            <p style="font-size: 24px; font-weight: bold; letter-spacing: 4px;">{System.Net.WebUtility.HtmlEncode(otpCode)}</p>
            <p>This code will expire in 10 minutes. You have a maximum of 3 attempts.</p>
            <p>If you did not request this code, you can safely ignore this email.</p>
            </body>
            </html>
            """;
        return (subject, body);
    }
}
