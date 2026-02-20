using Gatekeeper.Core.Interfaces;
using Gatekeeper.Infrastructure.Configuration;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Twilio;
using Twilio.Rest.Api.V2010.Account;
using Twilio.Types;

namespace Gatekeeper.Infrastructure.Notifications;

/// <summary>
/// SMS provider backed by the Twilio REST API.
/// Implements <see cref="ISmsProvider"/> using the official Twilio SDK.
/// </summary>
public sealed class TwilioSmsProvider : ISmsProvider
{
    private readonly TwilioOptions _options;
    private readonly ILogger<TwilioSmsProvider> _logger;

    /// <summary>
    /// Initializes the Twilio client with the configured credentials.
    /// </summary>
    /// <param name="options">Bound Twilio configuration (AccountSid, AuthToken, FromNumber).</param>
    /// <param name="logger">Structured logger.</param>
    public TwilioSmsProvider(
        IOptions<TwilioOptions> options,
        ILogger<TwilioSmsProvider> logger)
    {
        _options = options.Value;
        _logger = logger;

        // Initialize the global Twilio client once at construction time.
        // The SDK uses static state internally; Init is idempotent for the same credentials.
        TwilioClient.Init(_options.AccountSid, _options.AuthToken);
    }

    /// <inheritdoc />
    public async Task SendSmsAsync(string phoneNumber, string message, CancellationToken ct = default)
    {
        try
        {
            MessageResource resource = await MessageResource.CreateAsync(
                to: new PhoneNumber(phoneNumber),
                from: new PhoneNumber(_options.FromNumber),
                body: message);

            _logger.LogInformation(
                "SMS sent via Twilio to {PhoneNumber}, SID {MessageSid}, Status {Status}",
                phoneNumber,
                resource.Sid,
                resource.Status);
        }
        catch (Exception ex)
        {
            _logger.LogError(
                ex,
                "Failed to send SMS via Twilio to {PhoneNumber}",
                phoneNumber);

            throw;
        }
    }
}
