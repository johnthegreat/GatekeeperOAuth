namespace Gatekeeper.Core.Models.Dtos;

/// <summary>
/// DTO for impersonation session API responses.
/// Excludes sensitive data like token hashes.
/// </summary>
/// <param name="Id">Unique identifier of the impersonation session.</param>
/// <param name="AdminUserId">The administrator performing the impersonation.</param>
/// <param name="TargetUserId">The user being impersonated.</param>
/// <param name="ClientId">The OAuth client context.</param>
/// <param name="IsActive">Whether the session is currently active.</param>
/// <param name="RevokedReason">Reason the session was revoked, if applicable.</param>
/// <param name="CreatedAt">When the session was created.</param>
/// <param name="ExpiresAt">When the impersonation token expires.</param>
/// <param name="RevokedAt">When the session was explicitly revoked.</param>
/// <param name="EndedAt">When the session naturally ended.</param>
public sealed record ImpersonationSessionDto(
    Guid Id,
    Guid AdminUserId,
    Guid TargetUserId,
    string ClientId,
    bool IsActive,
    string? RevokedReason,
    DateTimeOffset CreatedAt,
    DateTimeOffset ExpiresAt,
    DateTimeOffset? RevokedAt,
    DateTimeOffset? EndedAt
);
