namespace Gatekeeper.Server.Configuration;

/// <summary>
/// Root configuration options bound from the "GATEKEEPER" section.
/// </summary>
public sealed class GatekeeperOptions
{
    public const string SectionName = "GATEKEEPER";

    public DatabaseOptions Database { get; set; } = new();
    public RedisOptions Redis { get; set; } = new();
    public SecurityOptions Security { get; set; } = new();
    public RateLimitingOptions RateLimiting { get; set; } = new();
    public AdminOptions Admin { get; set; } = new();
    public CorsOptions Cors { get; set; } = new();
    public ServerOptions Server { get; set; } = new();
    public EmailOptions Email { get; set; } = new();
    public TelemetryOptions Telemetry { get; set; } = new();
    public CaptchaOptions Captcha { get; set; } = new();
}

public sealed class DatabaseOptions
{
    public string ConnectionString { get; set; } = string.Empty;
}

public sealed class RedisOptions
{
    public string ConnectionString { get; set; } = string.Empty;
}

public sealed class SecurityOptions
{
    public string KeyEncryptionKey { get; set; } = string.Empty;
    public string PairwiseSubjectSalt { get; set; } = string.Empty;
    public int AccessTokenLifetimeMinutes { get; set; } = 5;
    public int RefreshTokenLifetimeHours { get; set; } = 24;
    public int AuthorizationCodeLifetimeSeconds { get; set; } = 60;
    public int AccountLockoutThreshold { get; set; } = 5;
    public int AccountLockoutDurationMinutes { get; set; } = 15;
    public int PasswordMinLength { get; set; } = 12;

    // Password strength requirements (Phase 4)
    public bool CheckPasswordBreaches { get; set; } = true;
    public bool RequirePasswordUppercase { get; set; } = false;
    public bool RequirePasswordLowercase { get; set; } = false;
    public bool RequirePasswordDigit { get; set; } = false;
    public bool RequirePasswordSpecialChar { get; set; } = false;

    public int Argon2MemoryMB { get; set; } = 64;
    public int Argon2Iterations { get; set; } = 3;
    public int Argon2Parallelism { get; set; } = 4;
    public int KeyRotationDays { get; set; } = 90;
    public int MaxConcurrentSessions { get; set; } = 5;
    public int SessionLifetimeHours { get; set; } = 24;
    public int PersistentSessionLifetimeDays { get; set; } = 30;
    public int SlidingExpirationMinutes { get; set; } = 60;
    public int PasswordHistoryDepth { get; set; } = 5;
    public int MfaGracePeriodDays { get; set; } = 30;
    public int PasswordConfirmationRequiredMinutes { get; set; } = 5;
    public int SuspiciousLoginThresholdHours { get; set; } = 1;
    public string SuspiciousLoginAction { get; set; } = "Notify";

    // OAuth 2.1 Compliance (Task 3.48)
    public bool EnforcePkceForAllClients { get; set; } = true;
    public bool DisableImplicitGrant { get; set; } = true;
    public bool DisableResourceOwnerPasswordCredentials { get; set; } = true;
    public bool RequireRedirectUriOnTokenExchange { get; set; } = true;

    // IP Filtering (Phase 4.46)
    public bool EnableIpFiltering { get; set; } = false;
    public string[] IpAllowlist { get; set; } = [];
    public string[] IpDenylist { get; set; } = [];

    // GDPR/Privacy - Data Retention (Phase 4.37-4.38)
    public int SessionRetentionDays { get; set; } = 90;
    public int AuditLogRetentionDays { get; set; } = 365;
    public int DeletedUserRetentionDays { get; set; } = 30;
    public int InactiveSessionCleanupDays { get; set; } = 7;

    // Account Linking (Phase 4.27-4.31)
    public bool AutoLinkAccountsByEmail { get; set; } = true;
    public bool AllowMultipleExternalAccounts { get; set; } = true;
    public bool RequireEmailVerificationForLinking { get; set; } = true;

    // FIPS 140-2 Compliance (Phase 8.10)
    public bool FipsMode { get; set; } = false;
}

public sealed class RateLimitingOptions
{
    public int RequestsPerMinute { get; set; } = 60;
    public int AuthEndpointRequestsPerMinute { get; set; } = 20;
}

public sealed class AdminOptions
{
    public string BootstrapApiKey { get; set; } = string.Empty;
}

public sealed class CorsOptions
{
    public string[] AllowedOrigins { get; set; } = [];
}

public sealed class ServerOptions
{
    public string Issuer { get; set; } = "https://localhost:5001";
}
