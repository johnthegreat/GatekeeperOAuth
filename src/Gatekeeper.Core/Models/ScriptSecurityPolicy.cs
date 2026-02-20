namespace Gatekeeper.Core.Models;

/// <summary>
/// Per-tenant security policy governing script execution limits, allowed modules,
/// and approval requirements.
/// </summary>
public sealed class ScriptSecurityPolicy
{
    /// <summary>Unique identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>Tenant this policy applies to.</summary>
    public Guid TenantId { get; set; }

    /// <summary>Global maximum execution time in milliseconds.</summary>
    public int MaxExecutionMs { get; set; } = 5000;

    /// <summary>Global maximum memory in megabytes.</summary>
    public int MaxMemoryMb { get; set; } = 16;

    /// <summary>JSON array of globally allowed module names.</summary>
    public string AllowedModulesJson { get; set; } = "[]";

    /// <summary>JSON array of denied operation names (e.g., "file_access", "network").</summary>
    public string DeniedOperationsJson { get; set; } = "[]";

    /// <summary>Whether new scripts require admin approval before activation.</summary>
    public bool RequireApproval { get; set; }

    /// <summary>Whether scripts must be signed by a trusted key before execution.</summary>
    public bool SignatureRequired { get; set; }

    /// <summary>When this policy was last updated.</summary>
    public DateTimeOffset UpdatedAt { get; set; } = DateTimeOffset.UtcNow;
}
