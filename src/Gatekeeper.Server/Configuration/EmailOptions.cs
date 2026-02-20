namespace Gatekeeper.Server.Configuration;

/// <summary>
/// Configuration options for email delivery (SMTP).
/// Bound from GATEKEEPER:Email configuration section.
/// </summary>
public sealed class EmailOptions
{
    public string SmtpHost { get; set; } = "localhost";
    public int SmtpPort { get; set; } = 587;
    public string? SmtpUsername { get; set; }
    public string? SmtpPassword { get; set; }
    public bool SmtpUseSsl { get; set; } = true;
    public string FromAddress { get; set; } = "noreply@gatekeeper.local";
    public string FromName { get; set; } = "Gatekeeper";
    public int VerificationTokenLifetimeMinutes { get; set; } = 1440;
    public int PasswordResetTokenLifetimeMinutes { get; set; } = 60;
}
