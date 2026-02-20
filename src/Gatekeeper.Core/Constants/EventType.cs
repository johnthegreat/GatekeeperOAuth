namespace Gatekeeper.Core.Constants;

/// <summary>
/// Types of auditable events in the system.
/// </summary>
public enum EventType
{
    /// <summary>User attempted to log in.</summary>
    UserLoginAttempted,

    /// <summary>User successfully logged in.</summary>
    UserLoginSucceeded,

    /// <summary>User login attempt failed.</summary>
    UserLoginFailed,

    /// <summary>User logged out.</summary>
    UserLoggedOut,

    /// <summary>MFA challenge was issued to user.</summary>
    MfaChallengeIssued,

    /// <summary>MFA challenge was successfully completed.</summary>
    MfaChallengeCompleted,

    /// <summary>MFA challenge failed.</summary>
    MfaChallengeFailed,

    /// <summary>Access or refresh token was issued.</summary>
    TokenIssued,

    /// <summary>Access token was refreshed.</summary>
    TokenRefreshed,

    /// <summary>Token was revoked.</summary>
    TokenRevoked,

    /// <summary>Token introspection was performed.</summary>
    TokenIntrospected,

    /// <summary>Refresh token was reused (potential attack).</summary>
    RefreshTokenReused,

    /// <summary>New user was registered.</summary>
    UserRegistered,

    /// <summary>User email was verified.</summary>
    UserEmailVerified,

    /// <summary>User changed their password.</summary>
    UserPasswordChanged,

    /// <summary>User requested password reset.</summary>
    UserPasswordResetRequested,

    /// <summary>User account was locked due to failed login attempts.</summary>
    UserAccountLocked,

    /// <summary>User account was unlocked.</summary>
    UserAccountUnlocked,

    /// <summary>User account was deleted.</summary>
    UserAccountDeleted,

    /// <summary>New OAuth client was created.</summary>
    ClientCreated,

    /// <summary>OAuth client was updated.</summary>
    ClientUpdated,

    /// <summary>Client secret was rotated.</summary>
    ClientSecretRotated,

    /// <summary>OAuth client was deleted.</summary>
    ClientDeleted,

    /// <summary>External IdP login was attempted.</summary>
    ExternalIdpLoginAttempted,

    /// <summary>External IdP login succeeded.</summary>
    ExternalIdpLoginSucceeded,

    /// <summary>External IdP account was linked to user.</summary>
    ExternalIdpAccountLinked,

    /// <summary>External IdP account was unlinked from user.</summary>
    ExternalIdpAccountUnlinked,

    /// <summary>Admin performed an action.</summary>
    AdminActionPerformed,

    /// <summary>System configuration was changed.</summary>
    ConfigurationChanged,

    /// <summary>User granted consent to client.</summary>
    ConsentGranted,

    /// <summary>User revoked consent from client.</summary>
    ConsentRevoked,

    /// <summary>New session was created.</summary>
    SessionCreated,

    /// <summary>Session was destroyed.</summary>
    SessionDestroyed,

    /// <summary>Concurrent session limit was reached.</summary>
    ConcurrentSessionLimitReached,

    /// <summary>HTTP request was processed (general audit trail).</summary>
    RequestProcessed,

    // ── Phase 5: WebAuthn / Passkeys ─────────────────────────

    /// <summary>WebAuthn credential registration was initiated.</summary>
    WebAuthnRegistrationStarted,

    /// <summary>WebAuthn credential was successfully registered.</summary>
    WebAuthnCredentialRegistered,

    /// <summary>WebAuthn credential registration failed.</summary>
    WebAuthnRegistrationFailed,

    /// <summary>WebAuthn authentication was initiated.</summary>
    WebAuthnAuthenticationStarted,

    /// <summary>WebAuthn authentication succeeded.</summary>
    WebAuthnAuthenticationSucceeded,

    /// <summary>WebAuthn authentication failed.</summary>
    WebAuthnAuthenticationFailed,

    /// <summary>WebAuthn credential was deleted.</summary>
    WebAuthnCredentialDeleted,

    /// <summary>WebAuthn credential was renamed.</summary>
    WebAuthnCredentialRenamed,

    // ── Phase 5: Passwordless (Magic Link + Email OTP) ───────

    /// <summary>Magic link was requested.</summary>
    MagicLinkRequested,

    /// <summary>Magic link was successfully verified.</summary>
    MagicLinkVerified,

    /// <summary>Magic link verification failed.</summary>
    MagicLinkVerificationFailed,

    /// <summary>Email OTP was sent.</summary>
    EmailOtpSent,

    /// <summary>Email OTP was successfully verified.</summary>
    EmailOtpVerified,

    /// <summary>Email OTP verification failed.</summary>
    EmailOtpVerificationFailed,

    // ── Phase 5: SMS OTP ─────────────────────────────────────

    /// <summary>SMS OTP was sent.</summary>
    SmsOtpSent,

    /// <summary>SMS OTP was successfully verified.</summary>
    SmsOtpVerified,

    /// <summary>SMS OTP verification failed.</summary>
    SmsOtpVerificationFailed,

    // ── Phase 5: Identifier-First Login ──────────────────────

    /// <summary>Identifier-first login lookup was performed.</summary>
    IdentifierLookupPerformed,

    // ── Phase 5: Device Fingerprinting ────────────────────────

    /// <summary>Device fingerprint was created for a session.</summary>
    DeviceFingerprintCreated,

    /// <summary>Device fingerprint mismatch was detected.</summary>
    DeviceFingerprintMismatchDetected,

    // ── Phase 5: Impersonation ────────────────────────────────

    /// <summary>Admin started impersonating a user.</summary>
    ImpersonationStarted,

    /// <summary>Impersonation session ended.</summary>
    ImpersonationEnded,

    /// <summary>Impersonation session was revoked.</summary>
    ImpersonationRevoked,

    // ── Phase 5: DPoP ─────────────────────────────────────────

    /// <summary>DPoP proof was validated successfully.</summary>
    DPoPProofValidated,

    /// <summary>DPoP proof was rejected.</summary>
    DPoPProofRejected,

    /// <summary>DPoP nonce was issued to client.</summary>
    DPoPNonceIssued,

    // ── Phase 5: JWE Token Encryption ─────────────────────────

    /// <summary>Token was encrypted (JWE).</summary>
    TokenEncrypted,

    /// <summary>Encryption key was created.</summary>
    EncryptionKeyCreated,

    /// <summary>Encryption key was rotated.</summary>
    EncryptionKeyRotated,

    // ── Phase 5: JWT Bearer Grant (RFC 7523) ───────────────────

    /// <summary>JWT bearer grant assertion was validated and token issued.</summary>
    JwtBearerGrantIssued,

    /// <summary>JWT bearer grant assertion validation failed.</summary>
    JwtBearerGrantFailed,

    // ── Phase 5: Hooks System ──────────────────────────────

    /// <summary>Hook execution completed successfully.</summary>
    HookExecutionSucceeded,

    /// <summary>Hook execution failed after all retry attempts.</summary>
    HookExecutionFailed,

    // ── Phase 5: Auth Flow Pipeline Hooks ──────────────────

    /// <summary>Pre-authorize hook point in the authorization code flow.</summary>
    PreAuthorize,

    /// <summary>Post-authorize hook point after authorization code is issued.</summary>
    PostAuthorize,

    /// <summary>Pre-token-issue hook point before access/refresh tokens are minted.</summary>
    PreTokenIssue,

    /// <summary>Post-token-issue hook point after tokens have been issued.</summary>
    PostTokenIssue,

    /// <summary>Pre-consent hook point before user consent is recorded.</summary>
    PreConsent,

    /// <summary>Post-consent hook point after user consent is recorded.</summary>
    PostConsent,

    /// <summary>Pre-registration hook point before a new user account is created.</summary>
    PreRegistration,

    /// <summary>Post-login hook point after a user successfully logs in.</summary>
    PostLogin,

    /// <summary>Pre-MFA challenge hook point before an MFA challenge is issued.</summary>
    PreMfaChallenge,

    /// <summary>Post-password-reset hook point after a password reset is completed.</summary>
    PostPasswordReset,

    // ── Phase 5: Bulk User Import / Export ────────────────────────

    /// <summary>A bulk user import operation was started.</summary>
    BulkImportStarted,

    /// <summary>A bulk user import operation completed successfully.</summary>
    BulkImportCompleted,

    /// <summary>A bulk user import operation failed.</summary>
    BulkImportFailed,

    /// <summary>A bulk user export operation was started.</summary>
    BulkExportStarted,

    /// <summary>A bulk user export operation completed.</summary>
    BulkExportCompleted,

    // ── Phase 6: Policy Engine ──────────────────────────────────

    /// <summary>A policy was evaluated.</summary>
    PolicyEvaluated,

    /// <summary>A policy rule was created.</summary>
    PolicyCreated,

    /// <summary>A policy rule was updated.</summary>
    PolicyUpdated,

    /// <summary>A policy rule was deleted.</summary>
    PolicyDeleted,

    // ── Phase 6: SCIM 2.0 ──────────────────────────────

    /// <summary>A SCIM user was provisioned.</summary>
    ScimUserCreated,

    /// <summary>A SCIM user was updated.</summary>
    ScimUserUpdated,

    /// <summary>A SCIM user was deprovisioned.</summary>
    ScimUserDeleted,

    /// <summary>A SCIM group was provisioned.</summary>
    ScimGroupCreated,

    /// <summary>A SCIM group was updated.</summary>
    ScimGroupUpdated,

    /// <summary>A SCIM group was deprovisioned.</summary>
    ScimGroupDeleted,

    // ── Phase 6: Adaptive Authentication ─────────────────

    /// <summary>A risk assessment was performed during authentication.</summary>
    RiskAssessmentPerformed,

    /// <summary>Step-up authentication was required due to elevated risk.</summary>
    StepUpAuthRequired,

    /// <summary>Step-up authentication was completed successfully.</summary>
    StepUpAuthCompleted,

    // ── Phase 6: Dynamic Groups ──────────────────────────────────

    /// <summary>A dynamic group's membership rule was evaluated.</summary>
    DynamicGroupEvaluated,

    /// <summary>A dynamic group's membership changed as a result of rule evaluation.</summary>
    DynamicGroupMembershipChanged,

    // ── Phase 6: Hierarchical Orgs + Custom Domains ───────

    /// <summary>An organization was moved to a different parent in the hierarchy.</summary>
    OrganizationHierarchyChanged,

    /// <summary>A custom domain was successfully verified via DNS TXT record.</summary>
    CustomDomainVerified,

    // ── Phase 6: User Migration + Inactive Detection ────────

    /// <summary>A user's legacy password hash was migrated to Argon2id.</summary>
    UserMigrationCompleted,

    /// <summary>An inactive user was detected based on login threshold.</summary>
    InactiveUserDetected,

    // ── Phase 6: External Callouts ──────────────────────────

    /// <summary>An external callout was executed successfully.</summary>
    ExternalCalloutExecuted,

    /// <summary>An external callout execution failed.</summary>
    ExternalCalloutFailed,

    // ── Phase 6: Enterprise Deployment ──────────────────────

    /// <summary>An audit log integrity check was performed.</summary>
    LogIntegrityCheckPerformed,

    // ── Phase 6: DSAR + Data Processing Agreements ────────

    /// <summary>A Data Subject Access Request was created.</summary>
    DsarCreated,

    /// <summary>A Data Subject Access Request was processed to completion.</summary>
    DsarCompleted,

    /// <summary>A user accepted a Data Processing Agreement.</summary>
    DpaAccepted,

    // ── Phase 6: Sign-Up Approval Workflow ─────────────────

    /// <summary>A sign-up approval request was submitted by a prospective user.</summary>
    SignUpApprovalSubmitted,

    /// <summary>A sign-up approval request was decided (approved or rejected) by an admin.</summary>
    SignUpApprovalDecided,

    // ── Phase 7: SAML 2.0 ──────────────────────────────────

    /// <summary>A SAML AuthnRequest was received by the IdP endpoint.</summary>
    SamlAuthnRequestReceived,

    /// <summary>A SAML assertion was issued by Gatekeeper acting as IdP.</summary>
    SamlAssertionIssued,

    /// <summary>A SAML assertion from an external IdP was validated.</summary>
    SamlAssertionValidated,

    /// <summary>SAML Single Logout was initiated.</summary>
    SamlSloInitiated,

    /// <summary>SAML Single Logout was completed.</summary>
    SamlSloCompleted,

    // ── Phase 7: LDAP / Active Directory ────────────────────

    /// <summary>An LDAP bind (authentication) was attempted.</summary>
    LdapBindAttempted,

    /// <summary>An LDAP bind succeeded.</summary>
    LdapBindSucceeded,

    /// <summary>An LDAP bind failed.</summary>
    LdapBindFailed,

    /// <summary>A directory sync operation was started.</summary>
    DirectorySyncStarted,

    /// <summary>A directory sync operation completed.</summary>
    DirectorySyncCompleted,

    // ── Phase 7: mTLS / Certificate Auth ────────────────────

    /// <summary>Client certificate authentication was attempted.</summary>
    CertificateAuthAttempted,

    /// <summary>Client certificate authentication succeeded.</summary>
    CertificateAuthSucceeded,

    /// <summary>Client certificate authentication failed.</summary>
    CertificateAuthFailed,

    /// <summary>A certificate pin violation was detected.</summary>
    CertificatePinViolation,

    // ── Phase 7: CIBA ───────────────────────────────────────

    /// <summary>A CIBA authentication request was initiated.</summary>
    CibaRequestInitiated,

    /// <summary>A CIBA authentication request was approved by the user.</summary>
    CibaRequestApproved,

    /// <summary>A CIBA authentication request was denied by the user.</summary>
    CibaRequestDenied,

    /// <summary>A CIBA authentication request expired.</summary>
    CibaRequestExpired,

    // ── Phase 7: Rich Authorization Requests ────────────────

    /// <summary>An authorization detail (RAR) was processed.</summary>
    RarAuthorizationDetailProcessed,

    /// <summary>An authorization detail type validation failed.</summary>
    RarTypeValidationFailed,

    // ── Phase 7: Custom Auth Flows ──────────────────────────

    /// <summary>A custom authentication flow was started.</summary>
    AuthFlowStarted,

    /// <summary>A step in a custom authentication flow was completed.</summary>
    AuthFlowStepCompleted,

    /// <summary>A custom authentication flow completed successfully.</summary>
    AuthFlowCompleted,

    /// <summary>A custom authentication flow failed.</summary>
    AuthFlowFailed,

    // ── Phase 7: Expression Language / OPA ──────────────────

    /// <summary>A policy expression was evaluated.</summary>
    ExpressionEvaluated,

    /// <summary>An OPA policy decision was requested.</summary>
    OpaDecisionRequested,

    // ── Phase 7: Compliance & Status ────────────────────────

    /// <summary>A compliance report was generated.</summary>
    ComplianceReportGenerated,

    /// <summary>System status changed (degraded, operational, etc.).</summary>
    SystemStatusChanged,

    // ── Phase 7: Migration ──────────────────────────────────

    /// <summary>A migration import operation was started.</summary>
    MigrationImportStarted,

    /// <summary>A migration import operation completed.</summary>
    MigrationImportCompleted,

    // ── Phase 7: Device Trust ───────────────────────────────

    /// <summary>A device posture evaluation was performed.</summary>
    DevicePostureEvaluated,

    /// <summary>A device posture check failed the policy requirements.</summary>
    DevicePostureFailed,

    // ── Phase 8: FAPI (Financial-grade API) ─────────────────

    /// <summary>FAPI profile enforcement was applied to a request.</summary>
    FapiProfileEnforced,

    /// <summary>A FAPI security profile violation was detected.</summary>
    FapiViolationDetected,

    /// <summary>A FAPI 2.0 grant was created via Grant Management API.</summary>
    GrantCreated,

    /// <summary>A FAPI 2.0 grant was revoked via Grant Management API.</summary>
    GrantRevoked,

    /// <summary>A JARM (JWT Secured Authorization Response) was signed.</summary>
    JarmResponseSigned,

    // ── Phase 8: HSM & FIPS 140-2 ───────────────────────────────

    /// <summary>An HSM key was generated.</summary>
    HsmKeyGenerated,

    /// <summary>An HSM key was destroyed.</summary>
    HsmKeyDestroyed,

    /// <summary>An HSM signing operation completed.</summary>
    HsmSigningCompleted,

    /// <summary>A FIPS 140-2 non-compliant operation was attempted.</summary>
    FipsViolationAttempted,

    // ── Phase 8: UMA 2.0 ───────────────────────────────────────────

    /// <summary>A UMA resource was registered.</summary>
    UmaResourceRegistered,

    /// <summary>A UMA resource was updated.</summary>
    UmaResourceUpdated,

    /// <summary>A UMA resource was deleted.</summary>
    UmaResourceDeleted,

    /// <summary>A UMA permission ticket was created.</summary>
    UmaPermissionTicketCreated,

    /// <summary>A UMA RPT (Requesting Party Token) was issued.</summary>
    UmaRptIssued,

    /// <summary>A UMA RPT request was denied by policy.</summary>
    UmaRptDenied,

    /// <summary>A UMA claims gathering interaction was initiated.</summary>
    UmaClaimsGatheringInitiated,

    /// <summary>A UMA policy was created or updated.</summary>
    UmaPolicyChanged,

    // ── Phase 8: Exotic Auth Protocols (Stream 4) ──────────────────

    /// <summary>A Kerberos SPNEGO authentication was attempted.</summary>
    KerberosAuthAttempted,
    /// <summary>A Kerberos SPNEGO authentication succeeded.</summary>
    KerberosAuthSucceeded,
    /// <summary>A Kerberos SPNEGO authentication failed.</summary>
    KerberosAuthFailed,

    /// <summary>A Smart Card / PIV / CAC authentication was attempted.</summary>
    SmartCardAuthAttempted,
    /// <summary>A Smart Card / PIV / CAC authentication succeeded.</summary>
    SmartCardAuthSucceeded,
    /// <summary>A Smart Card / PIV / CAC authentication failed.</summary>
    SmartCardAuthFailed,

    /// <summary>A CAS service ticket was issued.</summary>
    CasServiceTicketIssued,
    /// <summary>A CAS service ticket was validated.</summary>
    CasServiceTicketValidated,
    /// <summary>A CAS single logout was initiated.</summary>
    CasSloInitiated,

    /// <summary>A WS-Federation sign-in request was processed.</summary>
    WsFederationSignInCompleted,
    /// <summary>A WS-Federation sign-out was initiated.</summary>
    WsFederationSignOutInitiated,

    /// <summary>A WS-Trust token was issued.</summary>
    WsTrustTokenIssued,
    /// <summary>A WS-Trust token was validated.</summary>
    WsTrustTokenValidated,
    /// <summary>A WS-Trust token was cancelled (revoked).</summary>
    WsTrustTokenCancelled,
    /// <summary>A WS-Trust token was renewed.</summary>
    WsTrustTokenRenewed,

    /// <summary>A RADIUS Access-Request was received.</summary>
    RadiusAccessRequest,
    /// <summary>A RADIUS Access-Accept was sent.</summary>
    RadiusAccessAccept,
    /// <summary>A RADIUS Access-Reject was sent.</summary>
    RadiusAccessReject,

    /// <summary>A protocol adapter authentication was attempted.</summary>
    ProtocolAuthenticationAttempted,
    /// <summary>A protocol adapter configuration was changed.</summary>
    ProtocolConfigurationChanged,

    // ── Phase 8: HIPAA Compliance (Stream 5) ────────────────────────

    /// <summary>A HIPAA compliance report was generated.</summary>
    HipaaReportGenerated,
    /// <summary>PHI access was checked against minimum necessary policies.</summary>
    PhiAccessChecked,
    /// <summary>PHI access was granted under normal policy.</summary>
    PhiAccessGranted,
    /// <summary>PHI access was denied by minimum necessary policy.</summary>
    PhiAccessDenied,
    /// <summary>Break-the-glass emergency PHI access was invoked.</summary>
    BreakTheGlassAccess,
    /// <summary>A Business Associate Agreement was created.</summary>
    BaaCreated,
    /// <summary>A Business Associate Agreement was updated.</summary>
    BaaUpdated,
    /// <summary>A Business Associate Agreement was deleted.</summary>
    BaaDeleted,

    // Infrastructure as Code events
    /// <summary>A Terraform resource was synced with the API.</summary>
    TerraformResourceSynced,
    /// <summary>A Kubernetes resource was reconciled by the operator.</summary>
    K8sResourceReconciled,

    // GraphQL API events
    /// <summary>A GraphQL query was executed.</summary>
    GraphQlQueryExecuted,
    /// <summary>A GraphQL mutation was executed.</summary>
    GraphQlMutationExecuted,
    /// <summary>A GraphQL subscription was created.</summary>
    GraphQlSubscriptionCreated,

    // Platform Integration events (Stream 8)
    /// <summary>A Gatekeeper token was exchanged for cloud IAM credentials.</summary>
    CloudIamTokenExchanged,
    /// <summary>HRIS user sync completed successfully.</summary>
    HrisSyncCompleted,
    /// <summary>HRIS sync failed.</summary>
    HrisSyncFailed,
    /// <summary>Context-aware access was evaluated by the service mesh adapter.</summary>
    ContextAwareAccessEvaluated,

    // Scalability & Threat Intelligence events (Stream 9)
    /// <summary>A replication event was published to peer regions.</summary>
    ReplicationEventPublished,
    /// <summary>A replication conflict was resolved.</summary>
    ReplicationConflictResolved,
    /// <summary>A threat intelligence alert was raised (high-risk IP, credential stuffing, etc.).</summary>
    ThreatIntelAlertRaised,

    // ── Phase 9: Scripting Engine (Stream 4) ────────────────────────

    /// <summary>A script was executed successfully.</summary>
    ScriptExecuted,
    /// <summary>A script execution failed.</summary>
    ScriptFailed,
    /// <summary>A script definition was created.</summary>
    ScriptCreated,
    /// <summary>A script definition was updated.</summary>
    ScriptUpdated,
    /// <summary>A script definition was deleted.</summary>
    ScriptDeleted,
    /// <summary>A script was approved for execution.</summary>
    ScriptApproved,
    /// <summary>A script was rejected.</summary>
    ScriptRejected,
    /// <summary>A script security policy was updated.</summary>
    ScriptSecurityPolicyChanged
}
