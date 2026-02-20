using Gatekeeper.Core.Constants;

namespace Gatekeeper.Core.Models;

/// <summary>
/// Records a single execution attempt of a <see cref="HookDefinition"/>.
/// Each retry is logged as a separate execution record.
/// </summary>
public sealed class HookExecution
{
    /// <summary>Unique identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>FK to the hook definition that was executed.</summary>
    public Guid HookDefinitionId { get; set; }

    /// <summary>Navigation to the parent hook definition.</summary>
    public HookDefinition HookDefinition { get; set; } = null!;

    /// <summary>The event type that triggered this execution.</summary>
    public EventType EventType { get; set; }

    /// <summary>JSON payload that was sent to the hook endpoint.</summary>
    public string PayloadJson { get; set; } = string.Empty;

    /// <summary>HTTP status code returned by the hook endpoint.</summary>
    public int HttpStatusCode { get; set; }

    /// <summary>Response body returned by the hook endpoint (truncated if large).</summary>
    public string? ResponseBody { get; set; }

    /// <summary>Whether this execution attempt was successful (2xx status code).</summary>
    public bool Success { get; set; }

    /// <summary>Which attempt number this record represents (1-based).</summary>
    public int AttemptNumber { get; set; }

    /// <summary>Error message if the execution failed.</summary>
    public string? ErrorMessage { get; set; }

    /// <summary>Timestamp when this execution attempt was made.</summary>
    public DateTime ExecutedAt { get; set; }

    /// <summary>Duration of the HTTP request.</summary>
    public TimeSpan Duration { get; set; }
}
