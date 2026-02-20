using Gatekeeper.Core.Constants;

namespace Gatekeeper.Core.Models;

/// <summary>
/// Represents a Data Subject Access Request (DSAR) submitted by or on behalf of a user.
/// Covers GDPR Article 15 (access/export), Article 17 (erasure), and Article 16 (rectification).
/// </summary>
public sealed class DataSubjectRequest
{
    /// <summary>Unique identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>FK to the user whose data is subject to the request.</summary>
    public Guid UserId { get; set; }

    /// <summary>Optional tenant scoping. Null = global / single-tenant.</summary>
    public Guid? TenantId { get; set; }

    /// <summary>The type of data subject request (Export, Delete, Rectify).</summary>
    public DataSubjectRequestType Type { get; set; }

    /// <summary>Current processing status of the request.</summary>
    public DataSubjectRequestStatus Status { get; set; }

    /// <summary>Optional notes or reason provided at submission or during processing.</summary>
    public string? Notes { get; set; }

    /// <summary>
    /// JSON blob containing the response data (e.g. the exported user data payload).
    /// Populated only after successful processing of an Export-type DSAR.
    /// </summary>
    public string? ResponseData { get; set; }

    /// <summary>Timestamp when the request was created.</summary>
    public DateTime CreatedAt { get; set; }

    /// <summary>Timestamp when the request was completed or rejected. Null if still in progress.</summary>
    public DateTime? CompletedAt { get; set; }

    /// <summary>Navigation property to the requesting user.</summary>
    public User User { get; set; } = null!;
}
