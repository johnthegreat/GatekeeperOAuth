namespace Gatekeeper.Core.Constants;

/// <summary>
/// Enumerates the built-in step types available in an authentication flow pipeline.
/// </summary>
public enum AuthFlowStepType
{
    /// <summary>
    /// Verifies the user's password credential.
    /// </summary>
    PasswordVerify = 0,

    /// <summary>
    /// Issues and validates a multi-factor authentication challenge (TOTP, SMS OTP, etc.).
    /// </summary>
    MfaChallenge = 1,

    /// <summary>
    /// Presents an OAuth consent prompt for the requested scopes.
    /// </summary>
    ConsentPrompt = 2,

    /// <summary>
    /// Redirects the user to an external identity provider for authentication.
    /// </summary>
    ExternalIdpRedirect = 3,

    /// <summary>
    /// Runs a risk/fraud assessment against the current authentication attempt.
    /// </summary>
    RiskAssessment = 4,

    /// <summary>
    /// Invokes a custom webhook to perform external validation or enrichment.
    /// </summary>
    CustomWebhook = 5,

    /// <summary>
    /// Checks that the user's device satisfies configured posture requirements (MDM, OS version, etc.).
    /// </summary>
    DevicePostureCheck = 6,

    /// <summary>
    /// Validates a client certificate presented via mTLS.
    /// </summary>
    CertificateAuth = 7,

    /// <summary>
    /// Presents a custom form to the user and collects responses.
    /// </summary>
    FormPresentation = 8,

    /// <summary>
    /// Executes a sandboxed script (JavaScript or Python) for custom logic,
    /// claim enrichment, or external API callouts.
    /// </summary>
    ScriptExecution = 9
}
