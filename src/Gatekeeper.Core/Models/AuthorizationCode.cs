namespace Gatekeeper.Core.Models;

/// <summary>
/// Stored authorization code (hashed). Short-lived, single-use.
/// </summary>
public sealed class AuthorizationCode
{
    /// <summary>Unique identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>Tenant context.</summary>
    public Guid TenantId { get; set; }

    /// <summary>SHA-256 hash of the authorization code.</summary>
    public string CodeHash { get; set; } = string.Empty;

    /// <summary>FK to the client that requested the code.</summary>
    public Guid ClientId { get; set; }

    /// <summary>FK to the user who authorized the code.</summary>
    public Guid UserId { get; set; }

    /// <summary>Space-separated granted scopes.</summary>
    public string Scopes { get; set; } = string.Empty;

    /// <summary>Redirect URI used in the authorization request.</summary>
    public string RedirectUri { get; set; } = string.Empty;

    /// <summary>PKCE code challenge (if provided).</summary>
    public string? CodeChallenge { get; set; }

    /// <summary>PKCE code challenge method ("S256" or "plain").</summary>
    public string? CodeChallengeMethod { get; set; }

    /// <summary>OIDC nonce value.</summary>
    public string? Nonce { get; set; }

    /// <summary>When the user authenticated (for auth_time claim in ID token).</summary>
    public DateTimeOffset AuthTime { get; set; }

    /// <summary>When this code expires.</summary>
    public DateTimeOffset ExpiresAt { get; set; }

    /// <summary>When this code was consumed (null = not yet used).</summary>
    public DateTimeOffset? ConsumedAt { get; set; }

    /// <summary>Timestamp when the code was created.</summary>
    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>Navigation to client.</summary>
    public Client Client { get; set; } = null!;

    /// <summary>Navigation to user.</summary>
    public User User { get; set; } = null!;
}
