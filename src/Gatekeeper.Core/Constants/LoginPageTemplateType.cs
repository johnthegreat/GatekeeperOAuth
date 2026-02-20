namespace Gatekeeper.Core.Constants;

/// <summary>
/// Types of login page templates that can be customized per tenant.
/// </summary>
public enum LoginPageTemplateType
{
    /// <summary>Login / sign-in page.</summary>
    Login = 0,

    /// <summary>Registration / sign-up page.</summary>
    Registration = 1,

    /// <summary>OAuth consent page.</summary>
    Consent = 2,

    /// <summary>Error display page.</summary>
    Error = 3,

    /// <summary>MFA challenge page.</summary>
    MfaChallenge = 4,

    /// <summary>Password reset page.</summary>
    PasswordReset = 5
}
