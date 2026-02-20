namespace Gatekeeper.Core.Models;

/// <summary>
/// Represents a stored WebAuthn/FIDO2 credential (passkey or security key) for a user.
/// </summary>
public sealed class WebAuthnCredential
{
    /// <summary>Unique database identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>FK to the owning user.</summary>
    public Guid UserId { get; set; }

    /// <summary>
    /// The credential ID returned by the authenticator during registration.
    /// Stored as raw bytes; base64url-encoded when communicating with clients.
    /// </summary>
    public byte[] CredentialId { get; set; } = [];

    /// <summary>
    /// The credential public key in COSE format, as returned by the authenticator.
    /// </summary>
    public byte[] PublicKey { get; set; } = [];

    /// <summary>
    /// The user handle associated with this credential (used for discoverable flows).
    /// </summary>
    public byte[] UserHandle { get; set; } = [];

    /// <summary>
    /// Signature counter — used to detect cloned authenticators.
    /// Incremented by the authenticator on each assertion.
    /// </summary>
    public uint SignCount { get; set; }

    /// <summary>
    /// Attestation type declared during registration (e.g., "none", "packed", "tpm").
    /// </summary>
    public string AttestationType { get; set; } = string.Empty;

    /// <summary>
    /// The AAGUID of the authenticator, identifying the device model/make.
    /// Zero GUID for self-attestation or anonymous authenticators.
    /// </summary>
    public Guid AaGuid { get; set; }

    /// <summary>
    /// Whether this credential is a discoverable (resident) credential / passkey.
    /// When true, the user can authenticate without providing a username first.
    /// </summary>
    public bool IsDiscoverable { get; set; }

    /// <summary>
    /// Whether the authenticator reported backup eligibility (multi-device passkey).
    /// </summary>
    public bool IsBackupEligible { get; set; }

    /// <summary>
    /// Whether the authenticator reported the credential is currently backed up.
    /// </summary>
    public bool IsBackedUp { get; set; }

    /// <summary>
    /// JSON-serialized array of transport hints (e.g., ["usb", "nfc", "ble", "internal"]).
    /// Used to guide the browser's authenticator selection UI.
    /// </summary>
    public string? Transports { get; set; }

    /// <summary>
    /// Human-readable name the user has given to this credential (e.g., "YubiKey 5C").
    /// </summary>
    public string? FriendlyName { get; set; }

    /// <summary>Timestamp when the credential was registered.</summary>
    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>Timestamp of the most recent successful assertion with this credential.</summary>
    public DateTimeOffset? LastUsedAt { get; set; }

    /// <summary>Navigation property to the owning user.</summary>
    public User User { get; set; } = null!;
}
