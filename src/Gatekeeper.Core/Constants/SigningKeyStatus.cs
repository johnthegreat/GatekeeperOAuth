namespace Gatekeeper.Core.Constants;

/// <summary>
/// Status of a signing key.
/// </summary>
public enum SigningKeyStatus
{
    /// <summary>Key is active and used for signing new tokens.</summary>
    Active,

    /// <summary>Key has been rotated and is no longer used for signing, but still valid for verification.</summary>
    Rotated,

    /// <summary>Key has been revoked and should not be used for signing or verification.</summary>
    Revoked
}
