namespace Gatekeeper.Core.Models;

/// <summary>
/// Defines a named, ordered authentication pipeline for a tenant.
/// Each flow contains a JSON-serialised list of step definitions that the
/// <c>IAuthFlowOrchestrator</c> evaluates at login time.
/// </summary>
public sealed class AuthFlow
{
    /// <summary>
    /// Primary key.
    /// </summary>
    public Guid Id { get; set; }

    /// <summary>
    /// The tenant this flow belongs to.
    /// </summary>
    public Guid TenantId { get; set; }

    /// <summary>
    /// Human-readable name for the flow (e.g., "High Assurance MFA").
    /// Unique within a tenant.
    /// </summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>
    /// Optional description explaining when or why this flow is used.
    /// </summary>
    public string? Description { get; set; }

    /// <summary>
    /// JSON array of <c>AuthFlowStepDefinition</c> objects that make up this flow.
    /// Stored as text and deserialised by the orchestrator at runtime.
    /// </summary>
    public string StepsJson { get; set; } = "[]";

    /// <summary>
    /// When <c>true</c>, this flow is used for all authentications in the tenant
    /// that do not match a more specific flow assignment.
    /// Only one flow per tenant may be the default at a time.
    /// </summary>
    public bool IsDefault { get; set; }

    /// <summary>
    /// Indicates whether this flow is currently available for use.
    /// Disabled flows are ignored by the orchestrator.
    /// </summary>
    public bool IsActive { get; set; }

    /// <summary>
    /// The UTC timestamp when this flow record was created.
    /// </summary>
    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>
    /// The UTC timestamp when this flow record was last modified.
    /// </summary>
    public DateTimeOffset UpdatedAt { get; set; }
}
