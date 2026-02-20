using System.Net;
using System.Net.Mail;
using Gatekeeper.Core.Interfaces;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Notifications;

/// <summary>
/// SMTP-based email notification provider.
/// Never logs email body content (security).
/// </summary>
public sealed class SmtpNotificationProvider : INotificationProvider
{
    private readonly string _smtpHost;
    private readonly int _smtpPort;
    private readonly string? _smtpUsername;
    private readonly string? _smtpPassword;
    private readonly bool _smtpUseSsl;
    private readonly string _fromAddress;
    private readonly string _fromName;
    private readonly ILogger<SmtpNotificationProvider> _logger;

    /// <inheritdoc />
    public string Channel => "email";

    public SmtpNotificationProvider(
        string smtpHost,
        int smtpPort,
        string? smtpUsername,
        string? smtpPassword,
        bool smtpUseSsl,
        string fromAddress,
        string fromName,
        ILogger<SmtpNotificationProvider> logger)
    {
        _smtpHost = smtpHost;
        _smtpPort = smtpPort;
        _smtpUsername = smtpUsername;
        _smtpPassword = smtpPassword;
        _smtpUseSsl = smtpUseSsl;
        _fromAddress = fromAddress;
        _fromName = fromName;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task SendAsync(string recipient, string subject, string body, CancellationToken ct)
    {
        using var message = new MailMessage
        {
            From = new MailAddress(_fromAddress, _fromName),
            Subject = subject,
            Body = body,
            IsBodyHtml = true
        };
        message.To.Add(new MailAddress(recipient));

        using var client = new SmtpClient(_smtpHost, _smtpPort)
        {
            EnableSsl = _smtpUseSsl
        };

        if (!string.IsNullOrEmpty(_smtpUsername))
        {
            client.Credentials = new NetworkCredential(_smtpUsername, _smtpPassword);
        }

        await client.SendMailAsync(message, ct);

        // Never log email body — security
        _logger.LogInformation(
            "Sent email to {Recipient} with subject {Subject}",
            recipient, subject);
    }
}
