namespace Gatekeeper.Infrastructure.Configuration;

/// <summary>Twilio SMS provider configuration.</summary>
public sealed class TwilioOptions
{
    /// <summary>Configuration section name for binding.</summary>
    public const string SectionName = "GATEKEEPER:Twilio";

    /// <summary>Twilio Account SID.</summary>
    public string AccountSid { get; set; } = string.Empty;

    /// <summary>Twilio Auth Token.</summary>
    public string AuthToken { get; set; } = string.Empty;

    /// <summary>Twilio phone number to send from.</summary>
    public string FromNumber { get; set; } = string.Empty;
}
