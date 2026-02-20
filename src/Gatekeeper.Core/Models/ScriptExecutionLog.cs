namespace Gatekeeper.Core.Models;

/// <summary>
/// Audit log entry for a single script execution. Every invocation of a
/// <see cref="ScriptDefinition"/> is recorded for security and debugging.
/// </summary>
public sealed class ScriptExecutionLog
{
    /// <summary>Unique identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>The script that was executed.</summary>
    public Guid ScriptId { get; set; }

    /// <summary>Tenant in which the execution occurred.</summary>
    public Guid TenantId { get; set; }

    /// <summary>When execution started.</summary>
    public DateTimeOffset StartedAt { get; set; } = DateTimeOffset.UtcNow;

    /// <summary>When execution finished (null if still running or timed out).</summary>
    public DateTimeOffset? CompletedAt { get; set; }

    /// <summary>Actual execution duration in milliseconds.</summary>
    public int DurationMs { get; set; }

    /// <summary>Whether the script executed successfully.</summary>
    public bool Success { get; set; }

    /// <summary>Error message if the execution failed.</summary>
    public string? ErrorMessage { get; set; }

    /// <summary>SHA-256 hash of the input context (for deduplication and audit).</summary>
    public string? InputHash { get; set; }

    /// <summary>SHA-256 hash of the output result.</summary>
    public string? OutputHash { get; set; }

    /// <summary>Navigation property to the script definition.</summary>
    public ScriptDefinition Script { get; set; } = null!;
}
