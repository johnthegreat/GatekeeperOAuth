namespace Gatekeeper.Core.Constants;

/// <summary>
/// Type of actor performing an audited action.
/// </summary>
public enum ActorType
{
    /// <summary>Action performed by a user.</summary>
    User,

    /// <summary>Action performed by an OAuth client.</summary>
    Client,

    /// <summary>Action performed by the system.</summary>
    System,

    /// <summary>Action performed by an administrator.</summary>
    Admin
}
