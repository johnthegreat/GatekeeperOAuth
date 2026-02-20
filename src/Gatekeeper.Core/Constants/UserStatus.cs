namespace Gatekeeper.Core.Constants;

/// <summary>
/// Status of a user account.
/// </summary>
public enum UserStatus
{
    /// <summary>User account is active and can authenticate.</summary>
    Active,

    /// <summary>User account is inactive.</summary>
    Inactive,

    /// <summary>User account is locked due to security policy.</summary>
    Locked,

    /// <summary>User account is pending email verification.</summary>
    PendingVerification,

    /// <summary>User account is suspended by admin.</summary>
    Suspended,

    /// <summary>User account is deleted (soft delete).</summary>
    Deleted
}
