using Gatekeeper.Core.Constants;

namespace Gatekeeper.Core.Models.Dtos;

/// <summary>
/// Request DTO for creating a new hook definition.
/// </summary>
public sealed record CreateHookRequest
{
    /// <summary>Human-readable name for this hook.</summary>
    public string Name { get; init; } = string.Empty;

    /// <summary>The domain event type that triggers this hook.</summary>
    public string EventType { get; init; } = string.Empty;

    /// <summary>URL to deliver hook payloads to via HTTP POST.</summary>
    public string Url { get; init; } = string.Empty;

    /// <summary>HTTP request timeout in seconds. Default is 10.</summary>
    public int TimeoutSeconds { get; init; } = 10;

    /// <summary>Maximum number of retry attempts on failure. Default is 3.</summary>
    public int MaxRetries { get; init; } = 3;

    /// <summary>Whether this hook should be active immediately.</summary>
    public bool IsActive { get; init; } = true;
}

/// <summary>
/// Request DTO for updating an existing hook definition.
/// All fields are optional; only non-null values are applied.
/// </summary>
public sealed record UpdateHookRequest
{
    /// <summary>Updated name for the hook.</summary>
    public string? Name { get; init; }

    /// <summary>Updated event type for the hook.</summary>
    public string? EventType { get; init; }

    /// <summary>Updated URL for the hook.</summary>
    public string? Url { get; init; }

    /// <summary>Updated timeout in seconds.</summary>
    public int? TimeoutSeconds { get; init; }

    /// <summary>Updated maximum retry count.</summary>
    public int? MaxRetries { get; init; }

    /// <summary>Updated active status.</summary>
    public bool? IsActive { get; init; }
}

/// <summary>
/// Response DTO for a hook definition.
/// </summary>
public sealed record HookResponse
{
    /// <summary>Unique identifier.</summary>
    public Guid Id { get; init; }

    /// <summary>Human-readable name.</summary>
    public string Name { get; init; } = string.Empty;

    /// <summary>The event type that triggers this hook.</summary>
    public string EventType { get; init; } = string.Empty;

    /// <summary>URL that receives the hook payloads.</summary>
    public string Url { get; init; } = string.Empty;

    /// <summary>Whether the hook has an HMAC secret configured.</summary>
    public bool HasSecret { get; init; }

    /// <summary>HTTP request timeout in seconds.</summary>
    public int TimeoutSeconds { get; init; }

    /// <summary>Maximum retry attempts.</summary>
    public int MaxRetries { get; init; }

    /// <summary>Whether the hook is currently active.</summary>
    public bool IsActive { get; init; }

    /// <summary>Tenant ID (null for system-wide hooks).</summary>
    public Guid? TenantId { get; init; }

    /// <summary>When the hook was created.</summary>
    public DateTime CreatedAt { get; init; }

    /// <summary>When the hook was last updated.</summary>
    public DateTime? UpdatedAt { get; init; }
}

/// <summary>
/// Response DTO for a hook creation, including the one-time plaintext secret.
/// </summary>
public sealed record HookCreatedResponse
{
    /// <summary>The created hook details.</summary>
    public HookResponse Hook { get; init; } = null!;

    /// <summary>The plaintext HMAC secret. Store this securely; it will not be shown again.</summary>
    public string Secret { get; init; } = string.Empty;

    /// <summary>Advisory message about secret storage.</summary>
    public string Message { get; init; } = "Store the secret securely - it will not be shown again.";
}

/// <summary>
/// Response DTO for a hook execution log entry.
/// </summary>
public sealed record HookExecutionLogResponse
{
    /// <summary>Unique identifier of the execution.</summary>
    public Guid Id { get; init; }

    /// <summary>Hook definition ID.</summary>
    public Guid HookDefinitionId { get; init; }

    /// <summary>Event type that triggered the execution.</summary>
    public string EventType { get; init; } = string.Empty;

    /// <summary>HTTP status code returned.</summary>
    public int HttpStatusCode { get; init; }

    /// <summary>Whether the execution was successful.</summary>
    public bool Success { get; init; }

    /// <summary>Attempt number (1-based).</summary>
    public int AttemptNumber { get; init; }

    /// <summary>Error message if failed.</summary>
    public string? ErrorMessage { get; init; }

    /// <summary>When the execution occurred.</summary>
    public DateTime ExecutedAt { get; init; }

    /// <summary>Duration of the HTTP request in milliseconds.</summary>
    public double DurationMs { get; init; }
}
