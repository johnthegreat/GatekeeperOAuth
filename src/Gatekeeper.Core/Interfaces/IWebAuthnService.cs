using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Manages FIDO2/WebAuthn credential registration and authentication.
/// Implements the WebAuthn Level 2 spec and supports passkeys (synced discoverable credentials).
/// </summary>
public interface IWebAuthnService
{
    /// <summary>
    /// Begins a WebAuthn credential registration ceremony.
    /// Returns attestation options (challenge, relying party info, user info) to send to the browser.
    /// The returned <see cref="WebAuthnRegistrationOptions.SessionId"/> must be stored server-side
    /// (e.g., in cache keyed by session ID) and supplied on completion.
    /// </summary>
    /// <param name="userId">User ID initiating registration.</param>
    /// <param name="username">Username for display in authenticator UI.</param>
    /// <param name="displayName">Display name for authenticator UI.</param>
    /// <param name="ct">Cancellation token.</param>
    Task<WebAuthnRegistrationOptions> BeginRegistrationAsync(
        Guid userId,
        string username,
        string displayName,
        CancellationToken ct = default);

    /// <summary>
    /// Completes a WebAuthn credential registration ceremony.
    /// Verifies the authenticator attestation response, stores the new credential, and returns it.
    /// </summary>
    /// <param name="userId">User ID completing registration.</param>
    /// <param name="sessionId">Session ID from <see cref="BeginRegistrationAsync"/>.</param>
    /// <param name="attestationResponseJson">
    /// JSON-serialized <c>AuthenticatorAttestationRawResponse</c> received from the browser.
    /// </param>
    /// <param name="friendlyName">Optional user-provided name for the credential (e.g., "YubiKey 5C").</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The newly created <see cref="WebAuthnCredential"/>.</returns>
    /// <exception cref="InvalidOperationException">Thrown if attestation verification fails.</exception>
    Task<WebAuthnCredential> CompleteRegistrationAsync(
        Guid userId,
        string sessionId,
        string attestationResponseJson,
        string? friendlyName = null,
        CancellationToken ct = default);

    /// <summary>
    /// Begins a WebAuthn authentication ceremony.
    /// If <paramref name="userId"/> is null, a discoverable (passwordless) flow is initiated —
    /// the authenticator will present stored passkeys without requiring a username.
    /// </summary>
    /// <param name="userId">User ID for a non-discoverable flow, or null for passkey/discoverable flow.</param>
    /// <param name="ct">Cancellation token.</param>
    Task<WebAuthnAuthenticationOptions> BeginAuthenticationAsync(
        Guid? userId,
        CancellationToken ct = default);

    /// <summary>
    /// Completes a WebAuthn authentication ceremony.
    /// Verifies the authenticator assertion response and updates the signature counter.
    /// </summary>
    /// <param name="sessionId">Session ID from <see cref="BeginAuthenticationAsync"/>.</param>
    /// <param name="assertionResponseJson">
    /// JSON-serialized <c>AuthenticatorAssertionRawResponse</c> received from the browser.
    /// </param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>
    /// A tuple of (UserId, Credential) on success.
    /// </returns>
    /// <exception cref="InvalidOperationException">Thrown if assertion verification fails.</exception>
    Task<(Guid UserId, WebAuthnCredential Credential)> CompleteAuthenticationAsync(
        string sessionId,
        string assertionResponseJson,
        CancellationToken ct = default);

    /// <summary>
    /// Returns all WebAuthn credentials registered for a user.
    /// </summary>
    Task<IReadOnlyList<WebAuthnCredential>> GetCredentialsAsync(Guid userId, CancellationToken ct = default);

    /// <summary>
    /// Looks up a stored credential by its raw credential ID bytes.
    /// Used internally during authentication to load the stored public key + sign count.
    /// </summary>
    Task<WebAuthnCredential?> GetCredentialByIdAsync(byte[] credentialId, CancellationToken ct = default);

    /// <summary>
    /// Deletes a registered credential.
    /// Throws if the credential does not belong to <paramref name="userId"/>.
    /// </summary>
    Task DeleteCredentialAsync(Guid credentialId, Guid userId, CancellationToken ct = default);

    /// <summary>
    /// Updates the friendly name of a credential.
    /// Throws if the credential does not belong to <paramref name="userId"/>.
    /// </summary>
    Task UpdateCredentialNameAsync(Guid credentialId, Guid userId, string friendlyName, CancellationToken ct = default);
}
