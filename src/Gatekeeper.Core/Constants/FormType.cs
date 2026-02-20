namespace Gatekeeper.Core.Constants;

/// <summary>
/// Identifies the type/purpose of a custom form definition.
/// </summary>
public enum FormType
{
    /// <summary>User login / sign-in form.</summary>
    Login = 0,

    /// <summary>New user registration / sign-up form.</summary>
    Registration = 1,

    /// <summary>OAuth consent / scope-approval form.</summary>
    Consent = 2,

    /// <summary>User profile update form.</summary>
    ProfileUpdate = 3,

    /// <summary>Freeform custom form not tied to a specific auth action.</summary>
    Custom = 4
}
