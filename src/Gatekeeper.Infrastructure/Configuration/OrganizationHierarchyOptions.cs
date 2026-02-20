namespace Gatekeeper.Infrastructure.Configuration;

/// <summary>
/// Configuration options for organization hierarchy constraints.
/// Bound from the <c>GATEKEEPER:Organizations</c> configuration section.
/// </summary>
public sealed class OrganizationHierarchyOptions
{
    /// <summary>Configuration section name.</summary>
    public const string SectionName = "GATEKEEPER:Organizations";

    /// <summary>
    /// Maximum nesting depth allowed in the organization hierarchy.
    /// A root organization has depth 0; its children have depth 1, etc.
    /// Default: 5.
    /// </summary>
    public int MaxDepth { get; set; } = 5;
}
