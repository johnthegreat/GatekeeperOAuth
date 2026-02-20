namespace Gatekeeper.Core.Constants;

/// <summary>
/// Type of user credential.
/// </summary>
public enum CredentialType
{
    /// <summary>Password-based credential.</summary>
    Password,

    /// <summary>Time-based one-time password (TOTP) credential.</summary>
    Totp,

    /// <summary>WebAuthn/FIDO2 credential.</summary>
    WebAuthn,

    /// <summary>Backup code for account recovery.</summary>
    BackupCode
}
