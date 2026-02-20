namespace Gatekeeper.Core.Models;

/// <summary>
/// A reusable authentication flow template that can be instantiated
/// to create new flows. Templates may be built-in (system-wide) or
/// tenant-specific (created by admins).
/// </summary>
public sealed class FlowTemplate
{
    /// <summary>Primary key.</summary>
    public Guid Id { get; set; }

    /// <summary>
    /// The tenant this template belongs to. Null for built-in system templates
    /// that are available to all tenants.
    /// </summary>
    public Guid? TenantId { get; set; }

    /// <summary>Human-readable name for the template.</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>Description of the authentication scenario this template addresses.</summary>
    public string? Description { get; set; }

    /// <summary>Category for organizing templates (e.g., "Authentication", "MFA", "Registration").</summary>
    public string? Category { get; set; }

    /// <summary>JSON-serialized graph definition (nodes + edges) for the visual designer.</summary>
    public string? GraphJson { get; set; }

    /// <summary>JSON-serialized step definitions for the flat steps format.</summary>
    public string StepsJson { get; set; } = "[]";

    /// <summary>Whether this is a built-in system template (read-only).</summary>
    public bool IsBuiltIn { get; set; }

    /// <summary>UTC timestamp when this template was created.</summary>
    public DateTimeOffset CreatedAt { get; set; }
}
