using Gatekeeper.Core.Interfaces;
using Gatekeeper.Infrastructure.Auditing;
using Gatekeeper.Infrastructure.Configuration;
using Gatekeeper.Infrastructure.Crypto;
using Gatekeeper.Infrastructure.Events;
using Gatekeeper.Infrastructure.Federation;
using Gatekeeper.Infrastructure.Hooks;
using Gatekeeper.Infrastructure.HostedServices;
using Gatekeeper.Infrastructure.Localization;
using Gatekeeper.Infrastructure.Mfa;
using Gatekeeper.Infrastructure.Notifications;
using Gatekeeper.Infrastructure.Persistence;
using Gatekeeper.Infrastructure.Security;
using Gatekeeper.Infrastructure.Services;
using Gatekeeper.Infrastructure.Services.Steps;
using Gatekeeper.Infrastructure.Sessions;
using Gatekeeper.Infrastructure.TokenEngine;
using Gatekeeper.Infrastructure.WebAuthn;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Options;

namespace Gatekeeper.Server.Configuration;

/// <summary>
/// Extension methods for registering Gatekeeper services in the DI container.
/// Organized by layer to keep Program.cs clean.
/// </summary>
public static class ServiceCollectionExtensions
{
    /// <summary>
    /// Binds the GATEKEEPER configuration section to strongly-typed options.
    /// </summary>
    public static IServiceCollection AddGatekeeperOptions(
        this IServiceCollection services,
        IConfiguration configuration)
    {
        services.Configure<GatekeeperOptions>(configuration.GetSection(GatekeeperOptions.SectionName));
        services.Configure<SecurityOptions>(configuration.GetSection($"{GatekeeperOptions.SectionName}:Security"));
        services.Configure<RateLimitingOptions>(configuration.GetSection($"{GatekeeperOptions.SectionName}:RateLimiting"));
        services.Configure<AdminOptions>(configuration.GetSection($"{GatekeeperOptions.SectionName}:Admin"));
        services.Configure<CorsOptions>(configuration.GetSection($"{GatekeeperOptions.SectionName}:Cors"));
        services.Configure<ServerOptions>(configuration.GetSection($"{GatekeeperOptions.SectionName}:Server"));
        services.Configure<EmailOptions>(configuration.GetSection($"{GatekeeperOptions.SectionName}:Email"));
        services.Configure<CaptchaOptions>(configuration.GetSection($"{GatekeeperOptions.SectionName}:Captcha"));

        // ── Phase 5: WebAuthn + SMS/Twilio Options ──────────────
        services.Configure<WebAuthnOptions>(configuration.GetSection(WebAuthnOptions.SectionName));
        services.Configure<TwilioOptions>(configuration.GetSection(TwilioOptions.SectionName));

        // ── Phase 5: DPoP + JWE Options ─────────────────────────
        services.Configure<DPoPOptions>(configuration.GetSection(DPoPOptions.SectionName));
        services.Configure<JweOptions>(configuration.GetSection(JweOptions.SectionName));

        // ── Phase 5: Dynamic Client Registration ──────────────
        services.Configure<DcrOptions>(configuration.GetSection(DcrOptions.SectionName));

        // ── Phase 5: Syslog / SIEM Forwarding ─────────────────
        services.Configure<SyslogOptions>(configuration.GetSection(SyslogOptions.SectionName));

        // ── Phase 6: Adaptive Auth / Risk Scoring ─────────────
        services.Configure<RiskScoringOptions>(configuration.GetSection(RiskScoringOptions.SectionName));

        // ── Phase 6: Hierarchical Orgs + Custom Domains ───────
        services.Configure<OrganizationHierarchyOptions>(
            configuration.GetSection(OrganizationHierarchyOptions.SectionName));

        // ── Phase 6: Software Statement + Vault (Stream 13) ──
        services.Configure<SoftwareStatementOptions>(
            configuration.GetSection(SoftwareStatementOptions.SectionName));
        services.Configure<VaultOptions>(
            configuration.GetSection(VaultOptions.SectionName));

        // ── Phase 6: Inactive User Detection (Stream 8) ─────
        services.Configure<InactiveUserOptions>(configuration.GetSection(InactiveUserOptions.SectionName));

        // ── Phase 6: Dynamic Groups (Stream 6) ──────────────────
        services.Configure<DynamicGroupOptions>(
            configuration.GetSection(DynamicGroupOptions.SectionName));

        // ── Phase 7: mTLS (Stream 3) ─────────────────────────────
        services.Configure<MtlsOptions>(
            configuration.GetSection(MtlsOptions.SectionName));

        // ── Phase 7: OPA (Stream 7) ──────────────────────────────
        services.Configure<OpaOptions>(
            configuration.GetSection(OpaOptions.SectionName));

        // ── Phase 8: HSM (Stream 2) ────────────────────────────
        services.Configure<HsmOptions>(configuration.GetSection("GATEKEEPER:Hsm"));
        services.Configure<AwsCloudHsmOptions>(configuration.GetSection("GATEKEEPER:Hsm:AwsCloudHsm"));
        services.Configure<AzureKeyVaultOptions>(configuration.GetSection("GATEKEEPER:Hsm:AzureKeyVault"));

        // ── Phase 8: Kerberos (Stream 4) ────────────────────────
        services.Configure<KerberosOptions>(
            configuration.GetSection(KerberosOptions.SectionName));

        // ── Phase 8: RADIUS (Stream 4) ─────────────────────────
        services.Configure<RadiusOptions>(
            configuration.GetSection(RadiusOptions.SectionName));

        // ── Phase 8: Cloud IAM Token Exchange (Stream 8) ────────
        services.Configure<CloudIamOptions>(
            configuration.GetSection(CloudIamOptions.SectionName));

        // ── Phase 8: HRIS Integration (Stream 8) ────────────────
        services.Configure<HrisOptions>(
            configuration.GetSection(HrisOptions.SectionName));

        // ── Phase 8: Service Mesh (Stream 8) ────────────────────
        services.Configure<ServiceMeshOptions>(
            configuration.GetSection(ServiceMeshOptions.SectionName));

        // ── Phase 8: Replication (Stream 9) ────────────────────
        services.Configure<ReplicationOptions>(
            configuration.GetSection(ReplicationOptions.SectionName));

        // ── Phase 8: Multi-Region (Stream 9) ──────────────────
        services.Configure<MultiRegionOptions>(
            configuration.GetSection(MultiRegionOptions.SectionName));

        // ── Phase 8: Threat Intelligence (Stream 9) ───────────
        services.Configure<ThreatIntelOptions>(
            configuration.GetSection(ThreatIntelOptions.SectionName));

        return services;
    }

    /// <summary>
    /// Registers EF Core DbContext with Npgsql and tenant provider.
    /// </summary>
    public static IServiceCollection AddGatekeeperPersistence(
        this IServiceCollection services,
        IConfiguration configuration)
    {
        string connectionString = configuration[$"{GatekeeperOptions.SectionName}:Database:ConnectionString"]
            ?? configuration.GetConnectionString("DefaultConnection")
            ?? throw new InvalidOperationException(
                "Database connection string not configured. " +
                "Set GATEKEEPER__Database__ConnectionString environment variable.");

        services.AddDbContext<GatekeeperDbContext>((serviceProvider, options) =>
        {
            options.UseNpgsql(connectionString, npgsqlOptions =>
            {
                npgsqlOptions.MigrationsAssembly(typeof(GatekeeperDbContext).Assembly.FullName);
                npgsqlOptions.CommandTimeout(30);
            });
        });

        // Phase 1: single-tenant. Replaced by scoped provider in multi-tenant phases.
        services.AddScoped<ITenantProvider, DefaultTenantProvider>();

        return services;
    }

    /// <summary>
    /// Registers core domain services (grant handlers, token service, etc.).
    /// Implementations are added as they are built in Tasks 1.11–1.28.
    /// </summary>
    public static IServiceCollection AddGatekeeperCoreServices(this IServiceCollection services)
    {
        // ── Security & Crypto (Tasks 1.11–1.18) ─────────────────
        services.AddSingleton<IKeyEncryptionService>(sp =>
        {
            SecurityOptions securityOptions = sp.GetRequiredService<IOptions<SecurityOptions>>().Value;
            string kekHex = securityOptions.KeyEncryptionKey;
            if (string.IsNullOrWhiteSpace(kekHex))
                throw new InvalidOperationException(
                    "GATEKEEPER__Security__KeyEncryptionKey must be configured. " +
                    "Provide a 32-byte (64 hex character) key.");
            byte[] kek = Convert.FromHexString(kekHex);
            return new AesGcmKeyEncryptionService(kek);
        });

        services.AddHostedService<HostedServices.KeyEncryptionValidationService>();

        services.AddScoped<IKeyManager>(sp =>
        {
            GatekeeperDbContext db = sp.GetRequiredService<GatekeeperDbContext>();
            IKeyEncryptionService encryption = sp.GetRequiredService<IKeyEncryptionService>();
            SecurityOptions securityOptions = sp.GetRequiredService<IOptions<SecurityOptions>>().Value;
            ILogger<KeyManager> logger = sp.GetRequiredService<ILogger<KeyManager>>();
            return new KeyManager(db, encryption, securityOptions.KeyRotationDays, logger);
        });

        services.AddSingleton<IPasswordHasher>(sp =>
        {
            SecurityOptions securityOptions = sp.GetRequiredService<IOptions<SecurityOptions>>().Value;
            return new Argon2idPasswordHasher(
                securityOptions.Argon2MemoryMB,
                securityOptions.Argon2Iterations,
                securityOptions.Argon2Parallelism);
        });

        // ── Token Engine (Tasks 1.19–1.28) ──────────────────────
        services.AddSingleton<ITokenRevocationStore, InMemoryTokenRevocationStore>();

        services.AddScoped<ITokenService>(sp =>
        {
            IKeyManager keyManager = sp.GetRequiredService<IKeyManager>();
            IKeyEncryptionService encryption = sp.GetRequiredService<IKeyEncryptionService>();
            ITokenRevocationStore revocationStore = sp.GetRequiredService<ITokenRevocationStore>();
            ServerOptions serverOptions = sp.GetRequiredService<IOptions<ServerOptions>>().Value;
            ILogger<TokenService> logger = sp.GetRequiredService<ILogger<TokenService>>();
            return new TokenService(keyManager, encryption, revocationStore, serverOptions.Issuer, logger);
        });

        services.AddScoped<IOpaqueTokenService, OpaqueTokenService>();

        services.AddScoped<IClientAuthenticator, ClientSecretBasicAuthenticator>();
        services.AddScoped<IClientAuthenticator, ClientSecretPostAuthenticator>();
        services.AddScoped<IClientAuthenticator>(sp =>
        {
            GatekeeperDbContext db = sp.GetRequiredService<GatekeeperDbContext>();
            IHttpClientFactory httpClientFactory = sp.GetRequiredService<IHttpClientFactory>();
            ServerOptions serverOptions = sp.GetRequiredService<IOptions<ServerOptions>>().Value;
            ILogger<PrivateKeyJwtAuthenticator> logger = sp.GetRequiredService<ILogger<PrivateKeyJwtAuthenticator>>();
            return new PrivateKeyJwtAuthenticator(db, httpClientFactory, serverOptions.Issuer, logger);
        });
        services.AddScoped<IClientAuthenticator>(sp =>
        {
            GatekeeperDbContext db = sp.GetRequiredService<GatekeeperDbContext>();
            IPasswordHasher passwordHasher = sp.GetRequiredService<IPasswordHasher>();
            ServerOptions serverOptions = sp.GetRequiredService<IOptions<ServerOptions>>().Value;
            ILogger<ClientSecretJwtAuthenticator> logger = sp.GetRequiredService<ILogger<ClientSecretJwtAuthenticator>>();
            return new ClientSecretJwtAuthenticator(db, passwordHasher, serverOptions.Issuer, logger);
        });

        // Public client "none" authenticator — MUST be last so secret-based methods take priority.
        services.AddScoped<IClientAuthenticator, PublicClientAuthenticator>();

        // ── Grant Handlers (Tasks 1.20–1.21, Phase 2, Phase 4) ───
        services.AddScoped<IGrantHandler, ClientCredentialsGrantHandler>();
        services.AddScoped<IGrantHandler, TokenExchangeGrantHandler>();
        services.AddScoped<IGrantHandler, AuthorizationCodeGrantHandler>();
        services.AddScoped<IGrantHandler, RefreshTokenGrantHandler>();
        services.AddScoped<IGrantHandler, DeviceCodeGrantHandler>(); // RFC 8628

        // ── Phase 5: JWT Bearer Grant (RFC 7523 §2.1) ───────────
        services.AddScoped<IGrantHandler>(sp =>
        {
            GatekeeperDbContext db = sp.GetRequiredService<GatekeeperDbContext>();
            ITokenService tokenService = sp.GetRequiredService<ITokenService>();
            IOpaqueTokenService opaqueTokenService = sp.GetRequiredService<IOpaqueTokenService>();
            ITokenRevocationStore revocationStore = sp.GetRequiredService<ITokenRevocationStore>();
            IEventPublisher eventPublisher = sp.GetRequiredService<IEventPublisher>();
            ITenantProvider tenantProvider = sp.GetRequiredService<ITenantProvider>();
            IHttpClientFactory httpClientFactory = sp.GetRequiredService<IHttpClientFactory>();
            ServerOptions serverOptions = sp.GetRequiredService<IOptions<ServerOptions>>().Value;
            ILogger<JwtBearerGrantHandler> logger = sp.GetRequiredService<ILogger<JwtBearerGrantHandler>>();
            return new JwtBearerGrantHandler(
                db, tokenService, opaqueTokenService, revocationStore,
                eventPublisher, tenantProvider, httpClientFactory,
                serverOptions.Issuer, logger);
        });

        // ── Phase 4: Legacy Grants (4.32-4.34) — DEPRECATED ─────
        // Registered even when disabled so they can return proper error messages
        services.AddScoped<IGrantHandler>(sp =>
        {
            GatekeeperDbContext db = sp.GetRequiredService<GatekeeperDbContext>();
            ITokenService tokenService = sp.GetRequiredService<ITokenService>();
            IOpaqueTokenService opaqueTokenService = sp.GetRequiredService<IOpaqueTokenService>();
            IEventPublisher eventPublisher = sp.GetRequiredService<IEventPublisher>();
            ITenantProvider tenantProvider = sp.GetRequiredService<ITenantProvider>();
            SecurityOptions securityOptions = sp.GetRequiredService<IOptions<SecurityOptions>>().Value;
            ILogger<ImplicitGrantHandler> logger = sp.GetRequiredService<ILogger<ImplicitGrantHandler>>();
            return new ImplicitGrantHandler(
                db,
                tokenService,
                opaqueTokenService,
                eventPublisher,
                tenantProvider,
                securityOptions.DisableImplicitGrant,
                logger);
        });

        services.AddScoped<IGrantHandler>(sp =>
        {
            GatekeeperDbContext db = sp.GetRequiredService<GatekeeperDbContext>();
            IUserService userService = sp.GetRequiredService<IUserService>();
            IPasswordHasher passwordHasher = sp.GetRequiredService<IPasswordHasher>();
            ITokenService tokenService = sp.GetRequiredService<ITokenService>();
            IOpaqueTokenService opaqueTokenService = sp.GetRequiredService<IOpaqueTokenService>();
            IRefreshTokenStore refreshTokenStore = sp.GetRequiredService<IRefreshTokenStore>();
            IEventPublisher eventPublisher = sp.GetRequiredService<IEventPublisher>();
            ITenantProvider tenantProvider = sp.GetRequiredService<ITenantProvider>();
            SecurityOptions securityOptions = sp.GetRequiredService<IOptions<SecurityOptions>>().Value;
            ILogger<ResourceOwnerPasswordCredentialsGrantHandler> logger = sp.GetRequiredService<ILogger<ResourceOwnerPasswordCredentialsGrantHandler>>();
            return new ResourceOwnerPasswordCredentialsGrantHandler(
                db,
                userService,
                passwordHasher,
                tokenService,
                opaqueTokenService,
                refreshTokenStore,
                eventPublisher,
                tenantProvider,
                securityOptions.DisableResourceOwnerPasswordCredentials,
                logger);
        });

        // ── Phase 2: Stores ─────────────────────────────────────
        services.AddScoped<IAuthorizationCodeStore, AuthorizationCodeStore>();
        services.AddScoped<IRefreshTokenStore, RefreshTokenStore>();

        // ── Phase 4: Device Authorization Grant (RFC 8628) ──────
        services.AddScoped<IDeviceCodeStore, DeviceCodeStore>();

        // ── Phase 4: Pushed Authorization Requests (RFC 9126) ───
        services.AddScoped<IPushedAuthorizationRequestStore, PushedAuthorizationRequestStore>();

        // ── Phase 4: Back-Channel Logout (RFC 8959) ─────────────
        services.AddScoped<IBackChannelLogoutService>(sp =>
        {
            GatekeeperDbContext db = sp.GetRequiredService<GatekeeperDbContext>();
            IKeyManager keyManager = sp.GetRequiredService<IKeyManager>();
            IKeyEncryptionService encryption = sp.GetRequiredService<IKeyEncryptionService>();
            IHttpClientFactory httpClientFactory = sp.GetRequiredService<IHttpClientFactory>();
            string issuer = sp.GetRequiredService<IOptions<ServerOptions>>().Value.Issuer;
            ILogger<BackChannelLogoutService> logger = sp.GetRequiredService<ILogger<BackChannelLogoutService>>();
            return new BackChannelLogoutService(db, keyManager, encryption, httpClientFactory, issuer, logger);
        });

        // ── Phase 2: Consent + Scope Mapping ────────────────────
        services.AddScoped<IConsentService, ConsentService>();
        services.AddScoped<IScopeClaimMapper, ScopeClaimMapper>();

        // ── Phase 2: MFA ────────────────────────────────────────
        services.AddScoped<IMfaProvider, TotpMfaProvider>();
        services.AddScoped<IMfaProvider, WebAuthnMfaProvider>(); // Phase 5: WebAuthn as MFA
        services.AddScoped<IMfaDeviceService, MfaDeviceService>();

        // ── Phase 5: WebAuthn / Passkeys ────────────────────────
        services.AddScoped<IWebAuthnService, WebAuthnService>();

        // ── Phase 5: Impersonation ───────────────────────────────
        services.AddScoped<IImpersonationService, ImpersonationService>();

        // ── Phase 2: JIT Provisioner ────────────────────────────
        services.AddScoped<JitUserProvisioner>(sp =>
        {
            GatekeeperDbContext db = sp.GetRequiredService<GatekeeperDbContext>();
            IUserService userService = sp.GetRequiredService<IUserService>();
            IAccountLinkingService accountLinkingService = sp.GetRequiredService<IAccountLinkingService>();
            IEventPublisher eventPublisher = sp.GetRequiredService<IEventPublisher>();
            SecurityOptions securityOptions = sp.GetRequiredService<IOptions<SecurityOptions>>().Value;
            ILogger<JitUserProvisioner> logger = sp.GetRequiredService<ILogger<JitUserProvisioner>>();
            return new JitUserProvisioner(
                db,
                userService,
                accountLinkingService,
                eventPublisher,
                securityOptions.AutoLinkAccountsByEmail,
                securityOptions.RequireEmailVerificationForLinking,
                logger);
        });

        // ── Phase 3: RBAC, Organizations, Webhooks ─────────────
        services.AddScoped<IOrganizationService, OrganizationService>();
        services.AddScoped<IRoleService, RoleService>();
        services.AddScoped<IGroupService, GroupService>();
        services.AddScoped<IWebhookService, WebhookService>();
        services.AddScoped<IApiKeyService, ApiKeyService>();
        services.AddScoped<IPasswordHistoryStore, PasswordHistoryStore>();
        services.AddScoped<IUserLifecycleService, UserLifecycleService>();

        // ── Phase 3: Anomaly Detection ─────────────────────────
        services.AddScoped<IAnomalyDetectionService>(sp =>
        {
            GatekeeperDbContext db = sp.GetRequiredService<GatekeeperDbContext>();
            SecurityOptions securityOptions = sp.GetRequiredService<IOptions<SecurityOptions>>().Value;
            ILogger<AnomalyDetectionService> logger = sp.GetRequiredService<ILogger<AnomalyDetectionService>>();

            // Parse action from string config
            SuspiciousLoginAction action = Enum.TryParse<SuspiciousLoginAction>(
                securityOptions.SuspiciousLoginAction, true, out var parsed)
                ? parsed
                : SuspiciousLoginAction.Notify;

            return new AnomalyDetectionService(
                db,
                securityOptions.SuspiciousLoginThresholdHours,
                action,
                logger);
        });

        // ── CRUD Services (Tasks 1.29–1.34, 1.38) ──────────────
        services.AddScoped<IClientService, ClientService>();
        services.AddScoped<IScopeService, ScopeService>();
        services.AddScoped<ISigningKeyService, SigningKeyService>();
        services.AddScoped<IIdentityProviderService, IdentityProviderService>();

        services.AddScoped<IUserService>(sp =>
        {
            GatekeeperDbContext db = sp.GetRequiredService<GatekeeperDbContext>();
            IPasswordHasher passwordHasher = sp.GetRequiredService<IPasswordHasher>();
            SecurityOptions securityOptions = sp.GetRequiredService<IOptions<SecurityOptions>>().Value;
            ILogger<UserService> logger = sp.GetRequiredService<ILogger<UserService>>();
            return new UserService(
                db, passwordHasher,
                securityOptions.AccountLockoutThreshold,
                securityOptions.AccountLockoutDurationMinutes,
                logger);
        });

        // ── Phase 5: Bulk User Import / Export (Stream 15) ─────────
        services.AddScoped<IBulkUserService, BulkUserService>();

        // ── Phase 6: Custom User Storage SPI (Stream 5) ─────────
        // DatabaseUserStore is registered directly so it can be resolved without
        // going through IUserStore (avoids circular dependency in UserStoreFactory).
        services.AddScoped<DatabaseUserStore>();
        services.AddScoped<IUserStore>(sp => sp.GetRequiredService<DatabaseUserStore>());
        services.AddScoped<IUserStoreFactory>(sp =>
            new UserStoreFactory(
                sp.GetRequiredService<DatabaseUserStore>(),
                sp.GetRequiredService<GatekeeperDbContext>(),
                sp.GetRequiredService<ILdapConnectionManager>(),
                sp.GetRequiredService<ITenantProvider>(),
                sp.GetRequiredService<ILogger<LdapUserStore>>()));

        // ── Phase 6: SCIM 2.0 (Stream 2) ────────────────────────
        services.AddScoped<IScimUserService, ScimUserService>();
        services.AddScoped<IScimGroupService, ScimGroupService>();

        // ── Phase 6: Dynamic Groups (Stream 6) ──────────────────
        services.AddScoped<IDynamicGroupService, DynamicGroupService>();
        services.AddScoped<IDynamicGroupEvaluationService, DynamicGroupEvaluationService>();

        // ── Phase 6: Policy Engine (Stream 1) ─────────────────────
        services.AddScoped<IPolicyStore, PolicyStore>();
        services.AddScoped<IPolicyEvaluator>(sp =>
        {
            IPolicyStore policyStore = sp.GetRequiredService<IPolicyStore>();
            ITenantProvider tenantProvider = sp.GetRequiredService<ITenantProvider>();
            IEventPublisher eventPublisher = sp.GetRequiredService<IEventPublisher>();
            IMemoryCache cache = sp.GetRequiredService<IMemoryCache>();
            ILogger<AbacPolicyEvaluator> logger = sp.GetRequiredService<ILogger<AbacPolicyEvaluator>>();
            return new AbacPolicyEvaluator(policyStore, tenantProvider, eventPublisher, cache, logger);
        });
        services.AddScoped<IPermissionService, PermissionService>();

        // ── Phase 6: Hierarchical Orgs + Custom Domains (Stream 7) ──
        services.AddScoped<IOrganizationHierarchyService, OrganizationHierarchyService>();

        // ── Phase 6: External Callouts + Rules Engine (Stream 11) ──
        services.AddScoped<IExternalCalloutService, ExternalCalloutService>();
        services.AddScoped<IRulesEngine, JsonRulesEngine>();

        // ── Phase 6: Sign-Up Approval Workflow (Stream 10) ──────
        services.AddScoped<ISignUpApprovalService, SignUpApprovalService>();

        // ── Phase 6: User Migration + Inactive Detection (Stream 8) ──
        services.AddScoped<IUserMigrationService, UserMigrationService>();
        services.AddScoped<IInactiveUserDetectionService, InactiveUserDetectionService>();

        // ── Phase 6: Enterprise Deployment (Stream 13) ────────────
        services.AddScoped<ISoftwareStatementValidator, SoftwareStatementValidator>();
        services.AddScoped<ISecretStore, EnvironmentSecretStore>();
        services.AddScoped<ILogIntegrityService, LogIntegrityService>();

        // ── Phase 6: DSAR + Data Processing Agreements (Stream 9) ──
        services.AddScoped<IDataSubjectRequestService, DataSubjectRequestService>();

        // ── Phase 7: SAML 2.0 (Stream 1) ─────────────────────────────
        services.AddScoped<ISamlAssertionBuilder>(sp =>
        {
            var keyManager = sp.GetRequiredService<IKeyManager>();
            var encryption = sp.GetRequiredService<IKeyEncryptionService>();
            var opts = sp.GetRequiredService<IOptions<GatekeeperOptions>>().Value;
            var logger = sp.GetRequiredService<ILogger<SamlAssertionBuilder>>();
            return new SamlAssertionBuilder(keyManager, encryption, opts.Server.Issuer, logger);
        });
        services.AddScoped<ISamlAssertionValidator, SamlAssertionValidator>();
        services.AddScoped<ISamlMetadataService>(sp =>
        {
            var keyManager = sp.GetRequiredService<IKeyManager>();
            var encryption = sp.GetRequiredService<IKeyEncryptionService>();
            var cache = sp.GetRequiredService<IDistributedCache>();
            var logger = sp.GetRequiredService<ILogger<SamlMetadataService>>();
            var opts = sp.GetRequiredService<IOptions<GatekeeperOptions>>().Value;
            return new SamlMetadataService(keyManager, encryption, cache, logger, opts.Server.Issuer);
        });
        services.AddScoped<ISamlService, SamlService>();

        // ── Phase 7: CIBA (Stream 4) ──────────────────────────────────
        services.AddScoped<ICibaService, CibaService>();
        services.AddScoped<IGrantHandler, CibaGrantHandler>();

        // ── Phase 7: RAR (Stream 5) ───────────────────────────────────
        services.AddScoped<IRarService, RarService>();

        // ── Phase 7: Auth Flow Orchestrator (Stream 6) ────────────────
        services.AddScoped<IAuthFlowOrchestrator, AuthFlowOrchestrator>();

        // ── Phase 7: Expression/OPA (Stream 7) ─────────────────────────
        services.AddScoped<IExpressionEvaluator, SimpleExpressionEvaluator>();
        services.AddScoped<IExpressionEvaluator, OpaExpressionEvaluator>();
        services.AddScoped<IOpaClient, OpaClient>();

        // ── Phase 7: Migration Tooling (Stream 9) ──────────────────────
        services.AddScoped<IMigrationImporter, KeycloakMigrationImporter>();
        services.AddScoped<IMigrationImporter, Auth0MigrationImporter>();
        services.AddScoped<IMigrationImporter, CognitoMigrationImporter>();

        // ── Phase 7: Compliance & Status (Stream 10) ─────────────────────
        services.AddScoped<IComplianceReportService, Soc2ComplianceReporter>();
        services.AddScoped<IComplianceReportService, Iso27001ComplianceReporter>();
        services.AddScoped<IComplianceReportService, HipaaComplianceReporter>();
        services.AddScoped<IPhiAccessService, PhiAccessService>();
        services.AddScoped<StatusPageService>();

        // ── Phase 7: Enterprise — Cluster Coordinator (Stream 11, 7.56) ──
        services.AddSingleton<IClusterCoordinator, RedisClusterCoordinator>();

        // ── Phase 7: Enterprise — Serverless Triggers (Stream 11, 7.57) ──
        services.AddSingleton<IServerlessTrigger, LambdaTrigger>();
        services.AddSingleton<IServerlessTrigger, AzureFunctionTrigger>();
        services.AddSingleton<IServerlessTrigger, WebhookTrigger>();

        // ── Phase 7: Enterprise — Device Trust (Stream 11, 7.58) ─────────
        services.AddScoped<IDeviceTrustService, DeviceTrustService>();

        // ── Phase 7: Enterprise — Token Binding (Stream 11, 7.59) ────────
        services.AddSingleton<ITokenBindingService, TokenBindingService>();

        // ── Phase 8: FAPI Profile Enforcers (Stream 1, 8.01–8.04) ──────
        services.AddSingleton<IFapiProfileEnforcer, Fapi1BaselineEnforcer>();
        services.AddSingleton<IFapiProfileEnforcer, Fapi1AdvancedEnforcer>();
        services.AddSingleton<IFapiProfileEnforcer, Fapi2SecurityEnforcer>();
        services.AddSingleton<IFapiCibaEnforcer, FapiCibaEnforcer>();

        // ── Phase 8: FAPI 2.0 Grant Management (Stream 1, 8.03) ────────
        services.AddScoped<IGrantManagementService, GrantManagementService>();

        // ── Phase 8: HSM & FIPS 140-2 (Stream 2, 8.07–8.10) ─────────
        services.AddSingleton<IHsmProvider, SoftwareHsmProvider>();
        services.AddSingleton<IFipsValidator>(sp =>
        {
            var opts = sp.GetRequiredService<IOptions<GatekeeperOptions>>().Value;
            var logger = sp.GetRequiredService<ILogger<FipsValidator>>();
            return new FipsValidator(opts.Security.FipsMode, logger);
        });

        // ── Phase 8: UMA 2.0 (Stream 3, 8.12–8.15) ─────────────────
        services.AddScoped<IUmaResourceService, UmaResourceService>();
        services.AddScoped<IUmaPermissionService, UmaPermissionService>();
        services.AddScoped<IUmaClaimsInteractionService, UmaClaimsInteractionService>();
        services.AddScoped<IUmaPolicyService, UmaPolicyService>();
        services.AddScoped<IGrantHandler, UmaTicketGrantHandler>();

        return services;
    }

    /// <summary>
    /// Registers infrastructure services (events, sessions, rate limiting, federation).
    /// Implementations are added as they are built in Tasks 1.35–1.42.
    /// </summary>
    public static IServiceCollection AddGatekeeperInfrastructure(this IServiceCollection services)
    {
        // ── Audit Sink (Task 1.17) ──────────────────────────────
        services.AddSingleton<DatabaseAuditSink>();
        services.AddSingleton<IAuditSink>(sp => sp.GetRequiredService<DatabaseAuditSink>());
        services.AddHostedService(sp => sp.GetRequiredService<DatabaseAuditSink>());

        // ── Event System (Task 1.42) ────────────────────────────
        services.AddScoped<IEventPublisher, EventPublisher>();
        services.AddScoped<IEventHandler, AuditEventHandler>();

        // ── Phase 5: Real-Time SSE Event Stream (5.54) ──────────
        // Singleton: maintains subscriber channels across requests.
        services.AddSingleton<IEventStreamService, EventStreamService>();
        // EventStreamEventHandler bridges IEventPublisher → IEventStreamService.
        // Registered as scoped IEventHandler so EventPublisher fans out to it.
        services.AddScoped<IEventHandler, EventStreamEventHandler>();

        // ── Phase 5: Syslog Audit Sink (5.55) ───────────────────
        // Registered as singleton (owns UDP/TCP socket lifetime).
        // Bridged to the event bus via SyslogEventHandler so it does not displace
        // the primary DatabaseAuditSink IAuditSink registration.
        services.AddSingleton<SyslogAuditSink>();
        services.AddScoped<IEventHandler, SyslogEventHandler>();

        // ── Phase 5: Hooks System ──────────────────────────────
        services.AddHttpClient("HookExecutor");
        services.AddScoped<IHookExecutor, HttpHookExecutor>();
        services.AddScoped<HookTriggerService>();
        services.AddScoped<IHookTriggerService>(sp => sp.GetRequiredService<HookTriggerService>());
        services.AddScoped<IEventHandler>(sp => sp.GetRequiredService<HookTriggerService>());
        services.AddScoped<AuthFlowHookPipeline>();

        // ── Sessions (Task 1.41) ────────────────────────────────
        services.AddScoped<ISessionStore, DatabaseSessionStore>();
        services.AddScoped<ISessionManagementService, SessionManagementService>();

        // ── CSRF (Task 1.14) ───────────────────────────────────────
        services.AddSingleton<ICsrfTokenProvider, InMemoryCsrfTokenProvider>();

        // ── Rate Limiting (Task 1.15) ───────────────────────────
        services.AddSingleton<IRateLimitStore, InMemoryRateLimitStore>();

        // ── Phase 2: Notifications ──────────────────────────────
        services.AddSingleton<INotificationProvider>(sp =>
        {
            EmailOptions emailOptions = sp.GetRequiredService<IOptions<EmailOptions>>().Value;
            ILogger<SmtpNotificationProvider> logger = sp.GetRequiredService<ILogger<SmtpNotificationProvider>>();
            return new SmtpNotificationProvider(
                emailOptions.SmtpHost,
                emailOptions.SmtpPort,
                emailOptions.SmtpUsername,
                emailOptions.SmtpPassword,
                emailOptions.SmtpUseSsl,
                emailOptions.FromAddress,
                emailOptions.FromName,
                logger);
        });

        // ── Federation (Tasks 1.35–1.37, Phase 4.18-4.26) ───────
        services.AddSingleton<IClaimMapper, DefaultClaimMapper>();
        services.AddSingleton<IClaimMapper, PlanningCenterMapper>();
        services.AddSingleton<IClaimMapper, GoogleMapper>();        // Phase 4.18-4.21
        services.AddSingleton<IClaimMapper, MicrosoftMapper>();     // Phase 4.22
        services.AddSingleton<IClaimMapper, AppleMapper>();         // Phase 4.23-4.24
        services.AddSingleton<IClaimMapper, GitHubMapper>();        // Phase 4.25-4.26
        services.AddSingleton<IClaimMapper, LinkedInMapper>();      // Phase 6.45
        services.AddSingleton<IClaimMapper, FacebookMapper>();      // Phase 6.45
        services.AddHttpClient<OidcExternalIdpAdapter>();
        services.AddScoped<IExternalIdpAdapter>(sp =>
        {
            HttpClient httpClient = sp.GetRequiredService<IHttpClientFactory>().CreateClient(nameof(OidcExternalIdpAdapter));
            IEnumerable<IClaimMapper> claimMappers = sp.GetRequiredService<IEnumerable<IClaimMapper>>();
            ILogger<OidcExternalIdpAdapter> logger = sp.GetRequiredService<ILogger<OidcExternalIdpAdapter>>();
            return new OidcExternalIdpAdapter(httpClient, claimMappers, logger);
        });

        // ── Phase 4: Breached Password Detection (HIBP) ─────────
        services.AddHttpClient<IBreachedPasswordService, HibpBreachedPasswordService>((serviceProvider, client) =>
        {
            client.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
            client.Timeout = TimeSpan.FromSeconds(5);
            client.DefaultRequestHeaders.UserAgent.ParseAdd("Gatekeeper-OAuth-Server/1.0");
        });

        // ── Phase 4: CAPTCHA (reCAPTCHA, hCaptcha, Turnstile) ───
        services.AddHttpClient<ICaptchaService, GoogleRecaptchaService>((serviceProvider, client) =>
        {
            client.Timeout = TimeSpan.FromSeconds(5);
        }).ConfigureAdditionalHttpMessageHandlers((handlers, sp) =>
        {
            // Configure service with options
        });

        services.AddScoped<ICaptchaService>(sp =>
        {
            HttpClient httpClient = sp.GetRequiredService<IHttpClientFactory>().CreateClient(nameof(GoogleRecaptchaService));
            CaptchaOptions captchaOptions = sp.GetRequiredService<IOptions<CaptchaOptions>>().Value;
            ILogger<GoogleRecaptchaService> logger = sp.GetRequiredService<ILogger<GoogleRecaptchaService>>();
            return new GoogleRecaptchaService(
                httpClient,
                captchaOptions.SecretKey,
                captchaOptions.Enabled,
                logger);
        });

        // ── Phase 4: Account Linking (4.27-4.31) ─────────────────
        services.AddScoped<IAccountLinkingService, AccountLinkingService>();

        // ── Phase 5: Passwordless (Magic Link + Email OTP) ──────
        services.AddScoped<IEmailMagicLinkService, EmailMagicLinkService>();
        services.AddScoped<IEmailOtpService, EmailOtpService>();

        // ── Phase 5: SMS OTP ─────────────────────────────────────
        services.AddSingleton<ISmsProvider, TwilioSmsProvider>();
        services.AddScoped<ISmsOtpService, SmsOtpService>();

        // ── Phase 5: Device Fingerprinting ───────────────────────
        services.AddScoped<IDeviceFingerprintService, DeviceFingerprintService>();

        // ── Phase 5: DPoP (RFC 9449) ─────────────────────────────
        services.AddSingleton<DPoPNonceStore>(sp =>
        {
            IConfiguration config = sp.GetRequiredService<IConfiguration>();
            DPoPOptions dpopOptions = new();
            config.GetSection(DPoPOptions.SectionName).Bind(dpopOptions);
            return new DPoPNonceStore(dpopOptions.NonceLifetimeSeconds);
        });
        services.AddSingleton<IDPoPProofValidator, DPoPProofValidator>();

        // ── Phase 5: Dynamic Client Registration (RFC 7591/7592) ─
        services.AddScoped<IDynamicClientRegistrationService>(sp =>
        {
            GatekeeperDbContext db = sp.GetRequiredService<GatekeeperDbContext>();
            IClientService clientService = sp.GetRequiredService<IClientService>();
            IPasswordHasher passwordHasher = sp.GetRequiredService<IPasswordHasher>();
            IEventPublisher eventPublisher = sp.GetRequiredService<IEventPublisher>();
            ITenantProvider tenantProvider = sp.GetRequiredService<ITenantProvider>();
            DcrOptions dcrOptions = sp.GetRequiredService<IOptions<DcrOptions>>().Value;
            ILogger<DynamicClientRegistrationService> logger = sp.GetRequiredService<ILogger<DynamicClientRegistrationService>>();

            var serviceOptions = new DcrServiceOptions
            {
                AllowOpenRegistration = dcrOptions.AllowOpenRegistration,
                RequireSoftwareStatement = dcrOptions.RequireSoftwareStatement,
                TrustedSoftwareStatementIssuers = dcrOptions.TrustedSoftwareStatementIssuers,
                TrustedIssuerJwksUris = dcrOptions.TrustedIssuerJwksUris,
                DefaultTokenEndpointAuthMethod = dcrOptions.DefaultTokenEndpointAuthMethod,
                AllowedGrantTypes = dcrOptions.AllowedGrantTypes,
                AllowedTokenEndpointAuthMethods = dcrOptions.AllowedTokenEndpointAuthMethods,
                DefaultClientSecretLifetimeSeconds = dcrOptions.DefaultClientSecretLifetimeSeconds,
                IssueRegistrationAccessToken = dcrOptions.IssueRegistrationAccessToken
            };

            return new DynamicClientRegistrationService(
                db, clientService, passwordHasher, eventPublisher, tenantProvider, serviceOptions, logger);
        });

        // ── Phase 5: Feature Flags + Hot Config Reload ───────────
        services.AddMemoryCache();
        services.AddDistributedMemoryCache();
        services.AddScoped<IFeatureFlagService, FeatureFlagService>();
        services.AddScoped<IConfigReloadService, ConfigReloadService>();

        // ── Phase 5: JWE Token Encryption ────────────────────────
        services.AddScoped<ITokenEncryptionService>(sp =>
        {
            GatekeeperDbContext db = sp.GetRequiredService<GatekeeperDbContext>();
            IKeyEncryptionService keyEncryption = sp.GetRequiredService<IKeyEncryptionService>();
            IEventPublisher eventPublisher = sp.GetRequiredService<IEventPublisher>();
            IHttpClientFactory httpClientFactory = sp.GetRequiredService<IHttpClientFactory>();
            JweOptions jweOptions = sp.GetRequiredService<IOptions<JweOptions>>().Value;
            ILogger<JweTokenEncryptionService> logger = sp.GetRequiredService<ILogger<JweTokenEncryptionService>>();

            var serviceOptions = new JweEncryptionServiceOptions
            {
                Enabled = jweOptions.Enabled,
                DefaultContentEncryption = jweOptions.DefaultContentEncryption,
                AllowedAlgorithms = jweOptions.AllowedAlgorithms,
                AllowedContentEncryptions = jweOptions.AllowedContentEncryptions
            };

            return new JweTokenEncryptionService(
                db, keyEncryption, eventPublisher, httpClientFactory,
                Microsoft.Extensions.Options.Options.Create(serviceOptions), logger);
        });

        // ── Phase 5: i18n Localization (singleton — resources are file-system cached) ──
        services.AddSingleton<ILocalizationService>(sp =>
        {
            IHostEnvironment env = sp.GetRequiredService<IHostEnvironment>();
            string resourceDirectory = System.IO.Path.Combine(env.ContentRootPath, "Resources");
            ILogger<LocalizationService> logger = sp.GetRequiredService<ILogger<LocalizationService>>();
            return new LocalizationService(resourceDirectory, logger);
        });

        // ── Phase 6: Adaptive Auth ───────────────────────
        services.AddScoped<IRiskScoringService, RiskScoringService>();
        services.AddScoped<IAdaptiveAuthService, AdaptiveAuthService>();

        // ── Phase 6: External Callouts (Stream 11) ───────
        services.AddHttpClient("ExternalCallouts");

        // ── Phase 6: Software Statement Validator (Stream 13) ──
        services.AddHttpClient("SoftwareStatementValidator");

        // ── Phase 6: Dynamic Groups background evaluator (Stream 6) ──
        services.AddHostedService<HostedServices.DynamicGroupEvaluationHostedService>();

        // ── Phase 7: Status Page background health check (Stream 10) ──
        services.AddHostedService<Gatekeeper.Infrastructure.HostedServices.StatusPageHostedService>();

        // ── Phase 7: SAML External IdP Adapter (Stream 1) ────────────
        services.AddScoped<SamlExternalIdpAdapter>();
        services.AddScoped<IExternalIdpAdapter>(sp => sp.GetRequiredService<SamlExternalIdpAdapter>());

        // ── Phase 7: LDAP/AD Integration (Stream 2) ──────────────────
        services.AddScoped<ILdapConnectionManager, LdapConnectionManager>();
        services.AddScoped<IDirectorySyncService, DirectorySyncService>();

        // ── Phase 7: mTLS / Certificate Auth (Stream 3) ──────────────
        services.AddScoped<ICertificateAuthService, CertificateAuthService>();
        services.AddScoped<ICertificatePinningService, CertificatePinningService>();

        // ── Phase 8: Exotic Auth Protocols (Stream 4) ───────────────
        services.AddScoped<IKerberosAuthService, KerberosAuthService>();
        services.AddScoped<ISmartCardAuthService, SmartCardAuthService>();
        services.AddScoped<ICasService, CasService>();

        services.AddScoped<IWsFederationService>(sp =>
        {
            var db = sp.GetRequiredService<GatekeeperDbContext>();
            var keyManager = sp.GetRequiredService<IKeyManager>();
            var keyEncryption = sp.GetRequiredService<IKeyEncryptionService>();
            var eventPublisher = sp.GetRequiredService<IEventPublisher>();
            var logger = sp.GetRequiredService<ILogger<WsFederationService>>();
            string issuer = sp.GetRequiredService<IOptions<ServerOptions>>().Value.Issuer;
            return new WsFederationService(db, keyManager, keyEncryption, eventPublisher, issuer, logger);
        });

        services.AddScoped<IWsTrustService>(sp =>
        {
            var db = sp.GetRequiredService<GatekeeperDbContext>();
            var keyManager = sp.GetRequiredService<IKeyManager>();
            var keyEncryption = sp.GetRequiredService<IKeyEncryptionService>();
            var eventPublisher = sp.GetRequiredService<IEventPublisher>();
            var logger = sp.GetRequiredService<ILogger<WsTrustService>>();
            string issuer = sp.GetRequiredService<IOptions<ServerOptions>>().Value.Issuer;
            return new WsTrustService(db, keyManager, keyEncryption, eventPublisher, issuer, logger);
        });

        // ── Phase 8: RADIUS (Stream 4) ────────────────────────────
        services.AddScoped<IRadiusService, RadiusService>();
        services.AddHostedService<RadiusHostedService>();

        // ── Phase 8: Protocol Adapter Registry (Stream 4) ─────────
        services.AddScoped<IProtocolAdapterRegistry, ProtocolAdapterRegistry>();

        // ── Phase 8: Cloud IAM Token Exchange (Stream 8) ──────────
        services.AddScoped<ICloudIamTokenExchangeService, CloudIamTokenExchangeService>();
        services.AddHttpClient("CloudIam");

        // ── Phase 8: HRIS Integration (Stream 8) ─────────────────
        services.AddScoped<IHrisProvider, BambooHrProvider>();
        services.AddScoped<IHrisProvider, WorkdayProvider>();
        services.AddScoped<IHrisIntegrationService, HrisIntegrationService>();
        services.AddHttpClient("HrisProvider");
        services.AddHostedService<HrisSyncHostedService>();

        // ── Phase 8: Service Mesh + Zero Trust (Stream 8) ─────────
        services.AddScoped<IServiceMeshAuthAdapter, ServiceMeshAuthAdapterService>();

        // ── Phase 8: Cross-Region Replication (Stream 9) ──────────
        services.AddScoped<IReplicationService, ReplicationService>();
        services.AddHostedService<ReplicationHostedService>();

        // ── Phase 8: Multi-Region Deployment (Stream 9) ───────────
        services.AddScoped<IMultiRegionService, MultiRegionService>();

        // ── Phase 8: Threat Intelligence (Stream 9) ───────────────
        services.AddScoped<IThreatIntelService, ThreatIntelService>();
        services.AddHttpClient("ThreatIntel");

        // ── Phase 9: Visual Flow Designer ──────────────────────────
        services.AddScoped<IFlowDesignerService, FlowDesignerService>();
        services.AddScoped<IFlowVersionService, FlowVersionService>();
        services.AddScoped<IFlowTemplateService, FlowTemplateService>();

        // ── Phase 9: Form Builder ────────────────────────────────────
        services.AddScoped<IFormBuilderService, FormBuilderService>();

        // ── Phase 9: Auth Flow Steps (Task 9.08) ─────────────────────
        services.AddScoped<IAuthFlowStep, FormPresentationStep>();

        // ── Phase 9: Theme & Branding ─────────────────────────────────
        services.AddScoped<IThemeService, ThemeService>();
        services.AddScoped<ILoginPageService, LoginPageService>();

        // ── Phase 9: Scripting Engine (Stream 4) ────────────────────────
        services.AddSingleton<JintScriptEngine>();
        services.AddSingleton<IScriptEngine>(sp => sp.GetRequiredService<JintScriptEngine>());
        services.AddSingleton<IExpressionEvaluator, JintExpressionEvaluator>();
        services.AddSingleton<PythonScriptEngine>();
        services.AddSingleton<IScriptEngine>(sp => sp.GetRequiredService<PythonScriptEngine>());
        services.AddSingleton<IExpressionEvaluator, PythonExpressionEvaluator>();
        services.AddScoped<IScriptLibraryService, ScriptLibraryService>();
        services.AddScoped<IAuthFlowStep, ScriptExecutionStep>();

        return services;
    }

    /// <summary>
    /// Registers CORS with a global policy from configuration.
    /// Per-client overrides are resolved at request time in later phases.
    /// </summary>
    public static IServiceCollection AddGatekeeperCors(
        this IServiceCollection services,
        IConfiguration configuration)
    {
        string[] allowedOrigins = configuration
            .GetSection($"{GatekeeperOptions.SectionName}:Cors:AllowedOrigins")
            .Get<string[]>() ?? [];

        services.AddCors(options =>
        {
            options.AddPolicy("GatekeeperGlobal", policy =>
            {
                if (allowedOrigins.Length > 0)
                    policy.WithOrigins(allowedOrigins);
                else
                    policy.AllowAnyOrigin();

                policy.WithMethods("GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS")
                      .WithHeaders("Content-Type", "Authorization", "X-CSRF-Token",
                                   "X-Correlation-ID", "Accept", "DPoP",
                                   "X-Api-Key", "X-Tenant-Id")
                      .WithExposedHeaders("X-CSRF-Token", "X-Correlation-ID", "Retry-After", "DPoP-Nonce")
                      .SetPreflightMaxAge(TimeSpan.FromSeconds(86400));
            });
        });

        return services;
    }
}
