using Gatekeeper.Core.Models;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// FAPI 2.0 Grant Management API — manages the lifecycle of authorization grants.
/// See: OpenID Connect Grant Management for OAuth 2.0 draft specification.
/// </summary>
public interface IGrantManagementService
{
    /// <summary>Creates a new grant for the specified client and user.</summary>
    Task<Grant> CreateGrantAsync(Guid tenantId, Guid clientId, Guid userId, string scopes, string? authorizationDetailsJson, CancellationToken ct);

    /// <summary>Retrieves a grant by its ID.</summary>
    Task<Grant?> GetGrantAsync(Guid grantId, CancellationToken ct);

    /// <summary>Retrieves all active grants for a user and client.</summary>
    Task<IReadOnlyList<Grant>> GetGrantsForUserAsync(Guid userId, Guid clientId, CancellationToken ct);

    /// <summary>Revokes a grant, making it inactive.</summary>
    Task<bool> RevokeGrantAsync(Guid grantId, CancellationToken ct);

    /// <summary>Updates the scopes and/or authorization details of an existing grant.</summary>
    Task<Grant?> UpdateGrantAsync(Guid grantId, string? scopes, string? authorizationDetailsJson, CancellationToken ct);
}
