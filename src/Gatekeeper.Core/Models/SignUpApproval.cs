using Gatekeeper.Core.Constants;

namespace Gatekeeper.Core.Models;

/// <summary>
/// Represents a user sign-up approval request that must be reviewed by an administrator
/// before the account is provisioned.
/// </summary>
public sealed class SignUpApproval
{
    /// <summary>
    /// Unique identifier for this approval request.
    /// </summary>
    public Guid Id { get; set; }

    /// <summary>
    /// Optional tenant identifier this approval is scoped to.
    /// Null indicates a global (non-tenant-scoped) approval.
    /// </summary>
    public Guid? TenantId { get; set; }

    /// <summary>
    /// Email address of the prospective user.
    /// </summary>
    public string Email { get; set; } = string.Empty;

    /// <summary>
    /// Optional display name provided by the prospective user at registration time.
    /// </summary>
    public string? DisplayName { get; set; }

    /// <summary>
    /// Current review status of the approval request.
    /// </summary>
    public ApprovalStatus Status { get; set; }

    /// <summary>
    /// Optional notes provided by the reviewer (admin) when approving or rejecting.
    /// </summary>
    public string? ReviewerNotes { get; set; }

    /// <summary>
    /// Identifier of the admin user who reviewed this request.
    /// Null when not yet reviewed.
    /// </summary>
    public Guid? ReviewedByUserId { get; set; }

    /// <summary>
    /// UTC timestamp when the sign-up approval was originally submitted.
    /// </summary>
    public DateTime RequestedAt { get; set; }

    /// <summary>
    /// UTC timestamp when the request was reviewed (approved or rejected).
    /// Null when not yet reviewed.
    /// </summary>
    public DateTime? ReviewedAt { get; set; }

    /// <summary>
    /// JSON blob containing the original registration request data supplied by the user.
    /// Persisted for auditing and potential replay upon approval.
    /// </summary>
    public string? RegistrationData { get; set; }
}
