using Gatekeeper.Core.Constants;

namespace Gatekeeper.Core.Models;

/// <summary>
/// Represents a webhook subscription that is triggered when a specific domain event occurs.
/// The hook sends an HTTP POST to the configured URL with a signed JSON payload.
/// </summary>
public sealed class HookDefinition
{
    /// <summary>Unique identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>Human-readable name for this hook.</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>The domain event type that triggers this hook.</summary>
    public EventType EventType { get; set; }

    /// <summary>URL to deliver hook payloads to via HTTP POST.</summary>
    public string Url { get; set; } = string.Empty;

    /// <summary>
    /// HMAC-SHA256 secret hash used to verify the stored secret.
    /// The plaintext secret is returned only once at creation time.
    /// </summary>
    public string? SecretHash { get; set; }

    /// <summary>
    /// Not persisted. Used only in API responses at creation time to return
    /// the plaintext HMAC signing secret to the caller.
    /// </summary>
    public string? Secret { get; set; }

    /// <summary>HTTP request timeout in seconds for this hook. Default is 10.</summary>
    public int TimeoutSeconds { get; set; } = 10;

    /// <summary>Maximum number of retry attempts on failure. Default is 3.</summary>
    public int MaxRetries { get; set; } = 3;

    /// <summary>Whether this hook is currently active and should receive events.</summary>
    public bool IsActive { get; set; }

    /// <summary>Tenant this hook belongs to (null for system-wide hooks).</summary>
    public Guid? TenantId { get; set; }

    /// <summary>Timestamp when the hook was created.</summary>
    public DateTime CreatedAt { get; set; }

    /// <summary>Timestamp when the hook was last updated.</summary>
    public DateTime? UpdatedAt { get; set; }

    /// <summary>Execution history for this hook.</summary>
    public List<HookExecution> Executions { get; set; } = [];
}
