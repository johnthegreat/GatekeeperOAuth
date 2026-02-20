namespace Gatekeeper.Core.Models;

/// <summary>
/// An initial access token (IAT) for gating dynamic client registration.
/// When DCR policy requires an IAT, clients must present this bearer token
/// to the registration endpoint. Tokens are single-use or limited-use.
/// </summary>
public sealed class InitialAccessToken
{
    /// <summary>Unique identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>Tenant this token belongs to.</summary>
    public Guid TenantId { get; set; }

    /// <summary>SHA-256 hash of the token value. Plaintext is returned once on creation.</summary>
    public string HashedValue { get; set; } = string.Empty;

    /// <summary>Optional description (e.g. "Partner onboarding token").</summary>
    public string? Description { get; set; }

    /// <summary>Maximum number of registrations allowed with this token (null = unlimited).</summary>
    public int? MaxUsages { get; set; }

    /// <summary>Number of times this token has been used.</summary>
    public int UsageCount { get; set; }

    /// <summary>When this token expires (null = never).</summary>
    public DateTimeOffset? ExpiresAt { get; set; }

    /// <summary>Whether this token has been revoked.</summary>
    public bool IsRevoked { get; set; }

    /// <summary>Timestamp when the token was created.</summary>
    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>Navigation to tenant.</summary>
    public Tenant Tenant { get; set; } = null!;
}
