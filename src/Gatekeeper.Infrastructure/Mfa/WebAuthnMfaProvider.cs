using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Mfa;

/// <summary>
/// MFA provider that uses WebAuthn/FIDO2 as a second factor.
/// Registration and credential management are handled by the dedicated WebAuthn endpoints;
/// this provider only handles MFA verification by delegating to <see cref="IWebAuthnService"/>.
/// </summary>
public sealed class WebAuthnMfaProvider : IMfaProvider
{
    private readonly IWebAuthnService _webAuthnService;
    private readonly ILogger<WebAuthnMfaProvider> _logger;

    /// <summary>
    /// Initializes a new instance of the <see cref="WebAuthnMfaProvider"/> class.
    /// </summary>
    /// <param name="webAuthnService">The WebAuthn service for credential operations.</param>
    /// <param name="logger">Logger instance.</param>
    public WebAuthnMfaProvider(
        IWebAuthnService webAuthnService,
        ILogger<WebAuthnMfaProvider> logger)
    {
        _webAuthnService = webAuthnService;
        _logger = logger;
    }

    /// <inheritdoc />
    public string ProviderType => "webauthn";

    /// <inheritdoc />
    /// <remarks>
    /// WebAuthn setup is handled through the dedicated /api/v1/auth/webauthn/register/* endpoints.
    /// This method returns a success result with no secret, since there is no separate MFA setup flow.
    /// </remarks>
    public Task<MfaSetupResult> SetupAsync(Guid userId, CancellationToken ct)
    {
        // WebAuthn credentials are registered via dedicated endpoints, not through the generic MFA setup flow.
        // Return success to indicate that no additional setup is needed from the MFA subsystem.
        _logger.LogInformation(
            "WebAuthn MFA setup requested for user {UserId} — no action needed, credentials are registered via WebAuthn endpoints",
            userId);

        return Task.FromResult(new MfaSetupResult(true));
    }

    /// <inheritdoc />
    /// <remarks>
    /// The <paramref name="code"/> parameter is expected to contain the JSON-serialized
    /// <c>AuthenticatorAssertionRawResponse</c> from the browser, along with the session ID
    /// in the format <c>sessionId:assertionResponseJson</c>.
    /// </remarks>
    public async Task<bool> VerifyAsync(Guid userId, string code, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(code))
        {
            _logger.LogWarning("WebAuthn MFA verification failed for user {UserId}: empty code", userId);
            return false;
        }

        // Expected format: "sessionId:assertionResponseJson"
        int separatorIndex = code.IndexOf(':');
        if (separatorIndex < 0 || separatorIndex >= code.Length - 1)
        {
            _logger.LogWarning("WebAuthn MFA verification failed for user {UserId}: invalid code format", userId);
            return false;
        }

        string sessionId = code[..separatorIndex];
        string assertionResponseJson = code[(separatorIndex + 1)..];

        try
        {
            (Guid authenticatedUserId, WebAuthnCredential _) =
                await _webAuthnService.CompleteAuthenticationAsync(sessionId, assertionResponseJson, ct);

            // Verify the authenticated user matches the expected user
            if (authenticatedUserId != userId)
            {
                _logger.LogWarning(
                    "WebAuthn MFA user mismatch: expected {ExpectedUserId}, got {ActualUserId}",
                    userId, authenticatedUserId);
                return false;
            }

            _logger.LogInformation("WebAuthn MFA verification succeeded for user {UserId}", userId);
            return true;
        }
        catch (InvalidOperationException ex)
        {
            _logger.LogWarning(ex, "WebAuthn MFA verification failed for user {UserId}", userId);
            return false;
        }
    }
}
