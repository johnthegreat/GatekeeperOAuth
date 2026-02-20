namespace Gatekeeper.Core.Models;

/// <summary>
/// Represents an external HTTP callout that can be triggered at specific points
/// during authentication flows. Callouts send a JSON payload to the configured
/// URL and optionally wait for a response.
/// </summary>
public sealed class ExternalCalloutDefinition
{
    /// <summary>Unique identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>Tenant this callout belongs to (null for system-wide callouts).</summary>
    public Guid? TenantId { get; set; }

    /// <summary>Human-readable name for this callout definition.</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>URL to deliver callout payloads to via HTTP POST.</summary>
    public string Url { get; set; } = string.Empty;

    /// <summary>
    /// When in the auth flow this callout should be triggered.
    /// Valid values: PreToken, PostLogin, PreRegistration, PostRegistration.
    /// </summary>
    public string TriggerPoint { get; set; } = string.Empty;

    /// <summary>HTTP request timeout in milliseconds. Default is 5000.</summary>
    public int TimeoutMs { get; set; } = 5000;

    /// <summary>Maximum number of retry attempts on failure. Default is 1.</summary>
    public int MaxRetries { get; set; } = 1;

    /// <summary>
    /// When true, the callout is executed as fire-and-forget and does not
    /// block the auth flow. Default is false.
    /// </summary>
    public bool IsAsync { get; set; }

    /// <summary>Whether this callout definition is currently active.</summary>
    public bool IsActive { get; set; }

    /// <summary>Timestamp when the callout was created.</summary>
    public DateTime CreatedAt { get; set; }

    /// <summary>
    /// Optional custom HTTP headers to include in the callout request.
    /// Stored as a JSON-serialized dictionary.
    /// </summary>
    public string? CustomHeadersJson { get; set; }
}
