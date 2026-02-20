namespace Gatekeeper.Core.Models;

/// <summary>
/// Represents a custom domain registered for an organization.
/// Organizations may register and verify custom domains for use in branding and routing.
/// </summary>
public sealed class CustomDomain
{
    /// <summary>Unique identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>The organization this domain belongs to.</summary>
    public Guid OrganizationId { get; set; }

    /// <summary>The domain name (e.g. "login.acme.com").</summary>
    public string Domain { get; set; } = string.Empty;

    /// <summary>Whether the domain has been verified via DNS TXT record.</summary>
    public bool IsVerified { get; set; }

    /// <summary>The DNS TXT verification token placed as a TXT record to prove domain ownership.</summary>
    public string? VerificationToken { get; set; }

    /// <summary>Timestamp when the domain record was created.</summary>
    public DateTime CreatedAt { get; set; }

    /// <summary>Timestamp when the domain was successfully verified, or null if not yet verified.</summary>
    public DateTime? VerifiedAt { get; set; }

    /// <summary>Navigation to the owning organization.</summary>
    public Organization Organization { get; set; } = null!;
}
