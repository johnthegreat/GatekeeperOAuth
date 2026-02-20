namespace Gatekeeper.Core.Models;

/// <summary>
/// Records a user's explicit acceptance of a specific Data Processing Agreement version.
/// </summary>
public sealed class DpaAcceptance
{
    /// <summary>Unique identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>FK to the user who accepted the agreement.</summary>
    public Guid UserId { get; set; }

    /// <summary>FK to the Data Processing Agreement that was accepted.</summary>
    public Guid DataProcessingAgreementId { get; set; }

    /// <summary>Timestamp when the user accepted the agreement.</summary>
    public DateTime AcceptedAt { get; set; }

    /// <summary>IP address from which acceptance was recorded. May be null if unavailable.</summary>
    public string? IpAddress { get; set; }

    /// <summary>Navigation property to the accepting user.</summary>
    public User User { get; set; } = null!;

    /// <summary>Navigation property to the Data Processing Agreement.</summary>
    public DataProcessingAgreement DataProcessingAgreement { get; set; } = null!;
}
