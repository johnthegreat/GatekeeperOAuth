using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;

namespace Gatekeeper.Infrastructure.Persistence;

/// <summary>
/// Primary EF Core DbContext for the Gatekeeper server.
/// Supports schema-per-tenant isolation via <see cref="ITenantProvider"/>.
/// Phase 1 operates in single-tenant mode using the "public" schema.
/// </summary>
public sealed class GatekeeperDbContext : DbContext
{
    private readonly ITenantProvider _tenantProvider;

    /// <summary>
    /// Initializes a new instance of <see cref="GatekeeperDbContext"/>.
    /// </summary>
    /// <param name="options">The EF Core context options (includes Npgsql provider config).</param>
    /// <param name="tenantProvider">
    /// Resolves the current tenant's PostgreSQL schema.
    /// Injected via DI; defaults to <see cref="DefaultTenantProvider"/> in Phase 1.
    /// </param>
    public GatekeeperDbContext(
        DbContextOptions<GatekeeperDbContext> options,
        ITenantProvider tenantProvider)
        : base(options)
    {
        _tenantProvider = tenantProvider;
    }

    // ── Core entities ──────────────────────────────────────────
    public DbSet<Tenant> Tenants => Set<Tenant>();
    public DbSet<User> Users => Set<User>();
    public DbSet<UserCredential> UserCredentials => Set<UserCredential>();
    public DbSet<UserExternalId> UserExternalIds => Set<UserExternalId>();
    public DbSet<Client> Clients => Set<Client>();
    public DbSet<ClientSecret> ClientSecrets => Set<ClientSecret>();
    public DbSet<ClientRedirectUri> ClientRedirectUris => Set<ClientRedirectUri>();
    public DbSet<ClientScope> ClientScopes => Set<ClientScope>();
    public DbSet<Scope> Scopes => Set<Scope>();
    public DbSet<Role> Roles => Set<Role>();
    public DbSet<RolePermission> RolePermissions => Set<RolePermission>();
    public DbSet<Group> Groups => Set<Group>();
    public DbSet<GroupMember> GroupMembers => Set<GroupMember>();
    public DbSet<IdentityProvider> IdentityProviders => Set<IdentityProvider>();
    public DbSet<SigningKey> SigningKeys => Set<SigningKey>();
    public DbSet<AuditEvent> AuditEvents => Set<AuditEvent>();
    public DbSet<Session> Sessions => Set<Session>();
    public DbSet<Consent> Consents => Set<Consent>();

    // ── Phase 3: Organizations, RBAC, Webhooks ─────────────
    public DbSet<Organization> Organizations => Set<Organization>();
    public DbSet<OrganizationMember> OrganizationMembers => Set<OrganizationMember>();
    public DbSet<UserRole> UserRoles => Set<UserRole>();
    public DbSet<GroupRole> GroupRoles => Set<GroupRole>();
    public DbSet<Webhook> Webhooks => Set<Webhook>();
    public DbSet<WebhookDelivery> WebhookDeliveries => Set<WebhookDelivery>();
    public DbSet<ApiKey> ApiKeys => Set<ApiKey>();
    public DbSet<PasswordHistory> PasswordHistories => Set<PasswordHistory>();
    public DbSet<MfaRememberDevice> MfaRememberDevices => Set<MfaRememberDevice>();
    public DbSet<TermsOfService> TermsOfService => Set<TermsOfService>();
    public DbSet<UserTermsAcceptance> UserTermsAcceptances => Set<UserTermsAcceptance>();
    public DbSet<LoginAttempt> LoginAttempts => Set<LoginAttempt>();

    // ── Token storage (short-lived, high-churn) ─────────────
    public DbSet<AuthorizationCode> AuthorizationCodes => Set<AuthorizationCode>();
    public DbSet<RefreshToken> RefreshTokens => Set<RefreshToken>();
    public DbSet<DeviceCode> DeviceCodes => Set<DeviceCode>();
    public DbSet<OpaqueToken> OpaqueTokens => Set<OpaqueToken>();
    public DbSet<PushedAuthorizationRequest> PushedAuthorizationRequests => Set<PushedAuthorizationRequest>();

    // ── Phase 2: Verification tokens ────────────────────────
    public DbSet<EmailVerificationToken> EmailVerificationTokens => Set<EmailVerificationToken>();
    public DbSet<PasswordResetToken> PasswordResetTokens => Set<PasswordResetToken>();

    // ── Phase 5: WebAuthn / Passkeys ─────────────────────────
    public DbSet<WebAuthnCredential> WebAuthnCredentials => Set<WebAuthnCredential>();

    // ── Phase 5: Passwordless (Magic Link + Email OTP) ─────
    public DbSet<MagicLinkToken> MagicLinkTokens => Set<MagicLinkToken>();
    public DbSet<EmailOtpCode> EmailOtpCodes => Set<EmailOtpCode>();

    // ── Phase 5: SMS OTP ─────────────────────────────────────
    public DbSet<SmsOtpCode> SmsOtpCodes => Set<SmsOtpCode>();

    // ── Phase 5: Device Fingerprinting ───────────────────────
    public DbSet<DeviceFingerprint> DeviceFingerprints => Set<DeviceFingerprint>();

    // ── Phase 5: Impersonation ──────────────────────────────
    public DbSet<ImpersonationSession> ImpersonationSessions => Set<ImpersonationSession>();

    // ── Phase 5: JWE Encryption Keys ────────────────────────
    public DbSet<EncryptionKey> EncryptionKeys => Set<EncryptionKey>();

    // ── Phase 5: Dynamic Client Registration ─────────────
    public DbSet<InitialAccessToken> InitialAccessTokens => Set<InitialAccessToken>();

    // ── Phase 5: Hooks System ──────────────────────────────
    public DbSet<HookDefinition> HookDefinitions => Set<HookDefinition>();
    public DbSet<HookExecution> HookExecutions => Set<HookExecution>();

    // ── Phase 5: Feature Flags ────────────────────────────
    public DbSet<FeatureFlag> FeatureFlags => Set<FeatureFlag>();

    // ── Phase 5: i18n / Per-Client Branding ──────────────
    public DbSet<ClientBranding> ClientBrandings => Set<ClientBranding>();

    // ── Phase 6: Policy Engine ──────────────────────────
    public DbSet<PolicyRule> PolicyRules => Set<PolicyRule>();
    public DbSet<PolicySet> PolicySets => Set<PolicySet>();
    public DbSet<Permission> Permissions => Set<Permission>();

    // ── Phase 6: Adaptive Auth ──────────────────────────
    public DbSet<RiskAssessment> RiskAssessments => Set<RiskAssessment>();

    // ── Phase 6: Sign-Up Approval Workflow ───────────────
    public DbSet<SignUpApproval> SignUpApprovals => Set<SignUpApproval>();

    // ── Phase 6: Hierarchical Orgs + Custom Domains ──────
    public DbSet<CustomDomain> CustomDomains => Set<CustomDomain>();

    // ── Phase 6: External Callouts ──────────────────────
    public DbSet<ExternalCalloutDefinition> ExternalCalloutDefinitions => Set<ExternalCalloutDefinition>();

    // ── Phase 6: DSAR + Data Processing Agreements ──────
    public DbSet<DataSubjectRequest> DataSubjectRequests => Set<DataSubjectRequest>();
    public DbSet<DataProcessingAgreement> DataProcessingAgreements => Set<DataProcessingAgreement>();
    public DbSet<DpaAcceptance> DpaAcceptances => Set<DpaAcceptance>();

    // ── Phase 6: Log Tamper Detection ─────────────────────
    public DbSet<AuditLogHash> AuditLogHashes => Set<AuditLogHash>();

    // ── Phase 7: SAML 2.0 Federation ──────────────────────
    public DbSet<SamlServiceProviderConfig> SamlServiceProviderConfigs => Set<SamlServiceProviderConfig>();
    public DbSet<SamlIdentityProviderConfig> SamlIdentityProviderConfigs => Set<SamlIdentityProviderConfig>();

    // ── Phase 7: Certificate Auth (Task 7.18) ─────────────
    public DbSet<TrustedCertificate> TrustedCertificates => Set<TrustedCertificate>();
    public DbSet<CertificatePin> CertificatePins => Set<CertificatePin>();

    // ── Phase 7: Auth Flow Orchestration (Task 7.33) ──────
    public DbSet<AuthFlow> AuthFlows => Set<AuthFlow>();

    // ── Phase 9: Flow Designer ─────────────────────────────────
    public DbSet<FlowNode> FlowNodes => Set<FlowNode>();
    public DbSet<FlowEdge> FlowEdges => Set<FlowEdge>();
    public DbSet<FlowVersion> FlowVersions => Set<FlowVersion>();
    public DbSet<FlowTemplate> FlowTemplates => Set<FlowTemplate>();

    // ── Phase 9: Form Builder ────────────────────────────────────
    public DbSet<CustomForm> CustomForms => Set<CustomForm>();

    // ── Phase 9: Theme & Branding ─────────────────────────────────
    public DbSet<Theme> Themes => Set<Theme>();
    public DbSet<ThemeAsset> ThemeAssets => Set<ThemeAsset>();
    public DbSet<LoginPageTemplate> LoginPageTemplates => Set<LoginPageTemplate>();

    // ── Phase 7: LDAP / Directory Integration (Task 7.11) ──
    public DbSet<LdapConnectionConfig> LdapConnectionConfigs => Set<LdapConnectionConfig>();
    public DbSet<DirectorySyncResult> DirectorySyncResults => Set<DirectorySyncResult>();

    // ── Phase 7: CIBA — Client-Initiated Backchannel Auth (Task 7.24) ──
    public DbSet<CibaAuthRequest> CibaAuthRequests => Set<CibaAuthRequest>();

    // ── Phase 7: Rich Authorization Requests / RAR (Task 7.29) ──
    public DbSet<AuthorizationDetail> AuthorizationDetails => Set<AuthorizationDetail>();

    // ── Phase 8: FAPI 2.0 Grant Management ──
    public DbSet<Grant> Grants => Set<Grant>();

    // ── Phase 8: UMA 2.0 ──
    public DbSet<UmaResource> UmaResources => Set<UmaResource>();
    public DbSet<UmaPermissionTicket> UmaPermissionTickets => Set<UmaPermissionTicket>();
    public DbSet<UmaPolicy> UmaPolicies => Set<UmaPolicy>();

    // ── Phase 8: Exotic Auth Protocols (Stream 4) ──
    public DbSet<CasServiceTicket> CasServiceTickets => Set<CasServiceTicket>();

    // ── Phase 9: Scripting Engine (Stream 4) ──
    public DbSet<ScriptDefinition> ScriptDefinitions => Set<ScriptDefinition>();
    public DbSet<ScriptExecutionLog> ScriptExecutionLogs => Set<ScriptExecutionLog>();
    public DbSet<ScriptSecurityPolicy> ScriptSecurityPolicies => Set<ScriptSecurityPolicy>();

    // ── Phase 8: HIPAA Compliance (Stream 5) ──
    public DbSet<BusinessAssociateAgreement> BusinessAssociateAgreements => Set<BusinessAssociateAgreement>();
    public DbSet<PhiAccessPolicy> PhiAccessPolicies => Set<PhiAccessPolicy>();

    /// <inheritdoc />
    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        base.OnModelCreating(modelBuilder);

        // ── Schema-per-tenant isolation ──────────────────────────
        // Sets the default schema for all entities to the current
        // tenant's schema. In Phase 1 this is always "public".
        // TenantResolutionMiddleware will set the schema dynamically
        // in multi-tenant phases.
        string schema = _tenantProvider.GetCurrentSchema();
        modelBuilder.HasDefaultSchema(schema);

        // ── Entity configurations ────────────────────────────────
        // Applied from Gatekeeper.Infrastructure/Persistence/EntityConfigurations/
        // via IEntityTypeConfiguration<T> classes (Task 1.05).
        modelBuilder.ApplyConfigurationsFromAssembly(typeof(GatekeeperDbContext).Assembly);
    }
}
