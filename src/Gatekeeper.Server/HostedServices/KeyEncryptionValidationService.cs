using Gatekeeper.Core.Interfaces;
using Gatekeeper.Server.Configuration;
using Microsoft.Extensions.Options;

namespace Gatekeeper.Server.HostedServices;

/// <summary>
/// Validates the key-encryption-key (KEK) on startup.
/// Logs a warning in Development if not configured; throws in Production (fail-secure).
/// Also performs a round-trip encrypt/decrypt to verify the KEK works.
/// </summary>
public sealed class KeyEncryptionValidationService : IHostedService
{
    private readonly IKeyEncryptionService _encryption;
    private readonly IWebHostEnvironment _env;
    private readonly ILogger<KeyEncryptionValidationService> _logger;

    public KeyEncryptionValidationService(
        IKeyEncryptionService encryption,
        IWebHostEnvironment env,
        ILogger<KeyEncryptionValidationService> logger)
    {
        _encryption = encryption;
        _env = env;
        _logger = logger;
    }

    public Task StartAsync(CancellationToken cancellationToken)
    {
        try
        {
            // Round-trip test: encrypt then decrypt a known payload.
            byte[] testPayload = "gatekeeper-kek-validation-test"u8.ToArray();
            string encrypted = _encryption.Encrypt(testPayload);
            byte[] decrypted = _encryption.Decrypt(encrypted);

            if (!testPayload.AsSpan().SequenceEqual(decrypted))
            {
                string message = "KEK round-trip validation failed: decrypted output does not match input.";
                _logger.LogCritical(message);
                throw new InvalidOperationException(message);
            }

            _logger.LogInformation("Key encryption key validated successfully");
        }
        catch (Exception ex) when (ex is not InvalidOperationException)
        {
            if (_env.IsDevelopment())
            {
                _logger.LogWarning(ex,
                    "KEK validation failed in Development — signing key encryption may not work");
            }
            else
            {
                _logger.LogCritical(ex, "KEK validation failed — refusing to start in Production");
                throw;
            }
        }

        return Task.CompletedTask;
    }

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}
