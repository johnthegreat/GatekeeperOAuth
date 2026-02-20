namespace Gatekeeper.Infrastructure.Configuration;

/// <summary>
/// Configuration options for WebAuthn/FIDO2 (passkeys and security keys).
/// Bound from the "GATEKEEPER:WebAuthn" configuration section.
/// </summary>
public sealed class WebAuthnOptions
{
    /// <summary>Configuration section name for binding.</summary>
    public const string SectionName = "GATEKEEPER:WebAuthn";

    /// <summary>
    /// The relying party identifier — typically the domain name.
    /// Must match what the browser sends in <c>navigator.credentials.create()</c>.
    /// </summary>
    public string RelyingPartyId { get; set; } = "localhost";

    /// <summary>
    /// Human-readable relying party name shown in authenticator prompts.
    /// </summary>
    public string RelyingPartyName { get; set; } = "Gatekeeper";

    /// <summary>
    /// The origin expected in attestation/assertion responses.
    /// Must include scheme and port if non-standard (e.g., "https://localhost:5001").
    /// </summary>
    public string Origin { get; set; } = "https://localhost";

    /// <summary>
    /// Timeout in seconds for registration and authentication ceremonies.
    /// The browser will cancel the ceremony if the user does not respond within this window.
    /// </summary>
    public int CeremonyTimeoutSeconds { get; set; } = 300;
}
