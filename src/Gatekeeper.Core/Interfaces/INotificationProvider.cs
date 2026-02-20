namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Notification delivery provider (email, SMS, push). Phase 2+, interface defined in Phase 1.
/// </summary>
public interface INotificationProvider
{
    /// <summary>
    /// Channel this provider sends through (e.g. "email", "sms", "push").
    /// </summary>
    string Channel { get; }

    /// <summary>
    /// Sends a notification to the specified recipient.
    /// </summary>
    Task SendAsync(string recipient, string subject, string body, CancellationToken ct);
}
