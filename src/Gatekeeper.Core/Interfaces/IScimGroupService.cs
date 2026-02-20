using Gatekeeper.Core.Models.Dtos;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Service for managing groups via the SCIM 2.0 protocol (RFC 7643/7644).
/// Maps between SCIM Group resources and internal Group models.
/// </summary>
public interface IScimGroupService
{
    /// <summary>Creates a new group from a SCIM representation.</summary>
    Task<ScimGroup> CreateAsync(ScimGroup scimGroup, CancellationToken ct);

    /// <summary>Gets a group by internal ID, returning the SCIM representation.</summary>
    Task<ScimGroup?> GetByIdAsync(Guid id, CancellationToken ct);

    /// <summary>Lists groups with optional SCIM filter, supporting pagination.</summary>
    Task<ScimListResponse<ScimGroup>> ListAsync(string? filter, int startIndex, int count, CancellationToken ct);

    /// <summary>Replaces a group's attributes entirely (SCIM PUT).</summary>
    Task<ScimGroup> ReplaceAsync(Guid id, ScimGroup scimGroup, CancellationToken ct);

    /// <summary>Applies partial modifications to a group (SCIM PATCH).</summary>
    Task<ScimGroup> PatchAsync(Guid id, ScimPatchRequest patch, CancellationToken ct);

    /// <summary>Deletes a group (SCIM DELETE).</summary>
    Task DeleteAsync(Guid id, CancellationToken ct);
}
