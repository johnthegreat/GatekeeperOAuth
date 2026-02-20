namespace Gatekeeper.Core.Models;

/// <summary>
/// Represents a HIPAA Business Associate Agreement (BAA) between the covered
/// entity and a third-party business associate that handles PHI.
/// </summary>
public sealed class BusinessAssociateAgreement
{
    /// <summary>Unique identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>Tenant that owns this BAA.</summary>
    public Guid TenantId { get; set; }

    /// <summary>Optional link to the organization acting as the business associate.</summary>
    public Guid? OrganizationId { get; set; }

    /// <summary>Name of the counterparty (business associate).</summary>
    public string CounterpartyName { get; set; } = string.Empty;

    /// <summary>Date the agreement was signed.</summary>
    public DateTime SignedDate { get; set; }

    /// <summary>Date the agreement expires. Null means indefinite.</summary>
    public DateTime? ExpiresAt { get; set; }

    /// <summary>URL or path to the signed agreement document.</summary>
    public string? DocumentUrl { get; set; }

    /// <summary>Current status of the agreement (Active, Expired, Terminated).</summary>
    public string Status { get; set; } = "Active";

    /// <summary>Timestamp when the record was created.</summary>
    public DateTime CreatedAt { get; set; }

    /// <summary>Timestamp when the record was last updated.</summary>
    public DateTime UpdatedAt { get; set; }
}
