using Gatekeeper.Core.Constants;

namespace Gatekeeper.Core.Models;

/// <summary>
/// A reusable script stored in the script library. Scripts can be referenced by
/// auth flow steps for custom logic such as claim enrichment, transformations,
/// or external API callouts.
/// </summary>
public sealed class ScriptDefinition
{
    /// <summary>Unique identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>Tenant that owns this script.</summary>
    public Guid TenantId { get; set; }

    /// <summary>Human-readable name for the script.</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>Optional description of what this script does.</summary>
    public string? Description { get; set; }

    /// <summary>The scripting language (JavaScript or Python).</summary>
    public ExpressionLanguage Language { get; set; }

    /// <summary>The script source code.</summary>
    public string SourceCode { get; set; } = string.Empty;

    /// <summary>Whether this script is active and available for use.</summary>
    public bool IsActive { get; set; } = true;

    /// <summary>Maximum execution time in milliseconds before the script is killed.</summary>
    public int MaxExecutionMs { get; set; } = 5000;

    /// <summary>Maximum memory in megabytes the script may consume.</summary>
    public int MaxMemoryMb { get; set; } = 16;

    /// <summary>JSON array of module/package names the script is allowed to import.</summary>
    public string AllowedModulesJson { get; set; } = "[]";

    /// <summary>Approval status: Pending, Approved, or Rejected.</summary>
    public ScriptApprovalStatus ApprovalStatus { get; set; } = ScriptApprovalStatus.Approved;

    /// <summary>When the script was created.</summary>
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;

    /// <summary>When the script was last updated.</summary>
    public DateTimeOffset UpdatedAt { get; set; } = DateTimeOffset.UtcNow;
}
