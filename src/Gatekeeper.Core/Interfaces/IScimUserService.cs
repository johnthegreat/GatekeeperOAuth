using Gatekeeper.Core.Models.Dtos;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Service for managing users via the SCIM 2.0 protocol (RFC 7643/7644).
/// Maps between SCIM User resources and internal User models.
/// </summary>
public interface IScimUserService
{
    /// <summary>Creates a new user from a SCIM representation.</summary>
    Task<ScimUser> CreateAsync(ScimUser scimUser, CancellationToken ct);

    /// <summary>Gets a user by internal ID, returning the SCIM representation.</summary>
    Task<ScimUser?> GetByIdAsync(Guid id, CancellationToken ct);

    /// <summary>Lists users with optional SCIM filter, supporting pagination.</summary>
    Task<ScimListResponse<ScimUser>> ListAsync(string? filter, int startIndex, int count, CancellationToken ct);

    /// <summary>Replaces a user's attributes entirely (SCIM PUT).</summary>
    Task<ScimUser> ReplaceAsync(Guid id, ScimUser scimUser, CancellationToken ct);

    /// <summary>Applies partial modifications to a user (SCIM PATCH).</summary>
    Task<ScimUser> PatchAsync(Guid id, ScimPatchRequest patch, CancellationToken ct);

    /// <summary>Deletes a user (SCIM DELETE).</summary>
    Task DeleteAsync(Guid id, CancellationToken ct);
}
