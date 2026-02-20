namespace Gatekeeper.Core.Models;

/// <summary>
/// Records a user's acceptance of a specific terms of service version.
/// </summary>
public sealed class UserTermsAcceptance
{
    /// <summary>Unique identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>FK to the user.</summary>
    public Guid UserId { get; set; }

    /// <summary>FK to the terms of service version.</summary>
    public Guid TermsOfServiceId { get; set; }

    /// <summary>Timestamp when the user accepted the terms.</summary>
    public DateTimeOffset AcceptedAt { get; set; }

    /// <summary>IP address from which the terms were accepted.</summary>
    public string? IpAddress { get; set; }

    /// <summary>Navigation to user.</summary>
    public User User { get; set; } = null!;

    /// <summary>Navigation to terms of service.</summary>
    public TermsOfService TermsOfService { get; set; } = null!;
}
