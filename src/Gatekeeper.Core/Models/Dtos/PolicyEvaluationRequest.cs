namespace Gatekeeper.Core.Models.Dtos;

/// <summary>
/// Request for ABAC policy evaluation containing subject, resource, action, and environment attributes.
/// </summary>
public sealed record PolicyEvaluationRequest
{
    /// <summary>Subject attributes (user ID, roles, groups, custom attrs).</summary>
    public IDictionary<string, object> SubjectAttributes { get; init; } = new Dictionary<string, object>();

    /// <summary>Resource attributes (resource type, owner, classification).</summary>
    public IDictionary<string, object> ResourceAttributes { get; init; } = new Dictionary<string, object>();

    /// <summary>Action being performed (read, write, delete, etc.).</summary>
    public string Action { get; init; } = string.Empty;

    /// <summary>Environment attributes (time, IP, device, etc.).</summary>
    public IDictionary<string, object> EnvironmentAttributes { get; init; } = new Dictionary<string, object>();

    /// <summary>Optional: specific policy set to evaluate against. If null, evaluate all active policies.</summary>
    public Guid? PolicySetId { get; init; }
}
