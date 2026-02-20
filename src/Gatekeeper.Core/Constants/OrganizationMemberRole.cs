namespace Gatekeeper.Core.Constants;

/// <summary>
/// Role of a user within an organization.
/// </summary>
public enum OrganizationMemberRole
{
    /// <summary>Owner of the organization with full control.</summary>
    Owner,

    /// <summary>Administrator with management privileges.</summary>
    Admin,

    /// <summary>Regular member of the organization.</summary>
    Member
}
