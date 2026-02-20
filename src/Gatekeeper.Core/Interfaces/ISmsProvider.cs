namespace Gatekeeper.Core.Interfaces;

/// <summary>Abstraction over SMS delivery (Twilio, etc.).</summary>
public interface ISmsProvider
{
    /// <summary>Sends an SMS message to the given phone number.</summary>
    Task SendSmsAsync(string phoneNumber, string message, CancellationToken ct = default);
}
