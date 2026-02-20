namespace Gatekeeper.Core.Models;

/// <summary>
/// Represents a Data Processing Agreement (DPA) or privacy notice version
/// that users must accept before their data is processed.
/// </summary>
public sealed class DataProcessingAgreement
{
    /// <summary>Unique identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>Optional tenant scoping. Null = global / applies to all tenants.</summary>
    public Guid? TenantId { get; set; }

    /// <summary>Human-readable title of the agreement (e.g., "Data Processing Agreement v2").</summary>
    public string Title { get; set; } = string.Empty;

    /// <summary>Full content of the agreement in Markdown or plain text.</summary>
    public string Content { get; set; } = string.Empty;

    /// <summary>Semantic version identifier (e.g., "1.0", "2.1").</summary>
    public string Version { get; set; } = string.Empty;

    /// <summary>Whether this agreement version is currently the active/required one.</summary>
    public bool IsActive { get; set; }

    /// <summary>Timestamp when the agreement was created.</summary>
    public DateTime CreatedAt { get; set; }

    /// <summary>Timestamp when the agreement was last updated.</summary>
    public DateTime UpdatedAt { get; set; }

    /// <summary>Collection of user acceptances for this agreement version.</summary>
    public List<DpaAcceptance> Acceptances { get; set; } = [];
}
