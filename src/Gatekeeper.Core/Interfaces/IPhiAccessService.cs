using Gatekeeper.Core.Models;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Manages PHI (Protected Health Information) access controls including
/// minimum necessary enforcement, break-the-glass emergency access,
/// and Business Associate Agreement (BAA) lifecycle management.
/// </summary>
public interface IPhiAccessService
{
    /// <summary>
    /// Records a PHI access event with the specified purpose and enforces
    /// the minimum necessary rule by checking active access policies.
    /// </summary>
    /// <param name="userId">The user accessing PHI.</param>
    /// <param name="resourceId">The resource being accessed.</param>
    /// <param name="accessPurpose">The stated purpose for access (e.g., "Treatment", "Payment", "Operations").</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>True if access is permitted under current policies; false otherwise.</returns>
    Task<bool> CheckPhiAccessAsync(Guid userId, string resourceId, string accessPurpose, CancellationToken ct);

    /// <summary>
    /// Invokes break-the-glass emergency access, bypassing normal PHI
    /// access controls with mandatory audit logging.
    /// </summary>
    /// <param name="userId">The user invoking emergency access.</param>
    /// <param name="resourceId">The resource being accessed.</param>
    /// <param name="reason">The mandatory reason for emergency access.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>True if break-the-glass access was granted and logged.</returns>
    Task<bool> BreakTheGlassAsync(Guid userId, string resourceId, string reason, CancellationToken ct);

    // ── PHI Access Policy CRUD ───────────────────────────────────────

    /// <summary>
    /// Gets all PHI access policies for the current tenant.
    /// </summary>
    Task<IReadOnlyList<PhiAccessPolicy>> GetPoliciesAsync(CancellationToken ct);

    /// <summary>
    /// Creates a new PHI access policy.
    /// </summary>
    Task<PhiAccessPolicy> CreatePolicyAsync(PhiAccessPolicy policy, CancellationToken ct);

    /// <summary>
    /// Deletes a PHI access policy by ID.
    /// </summary>
    Task<bool> DeletePolicyAsync(Guid policyId, CancellationToken ct);

    // ── BAA CRUD ─────────────────────────────────────────────────────

    /// <summary>
    /// Lists all Business Associate Agreements for the current tenant.
    /// </summary>
    Task<IReadOnlyList<BusinessAssociateAgreement>> GetBaasAsync(CancellationToken ct);

    /// <summary>
    /// Gets a single BAA by ID.
    /// </summary>
    Task<BusinessAssociateAgreement?> GetBaaAsync(Guid baaId, CancellationToken ct);

    /// <summary>
    /// Creates a new Business Associate Agreement.
    /// </summary>
    Task<BusinessAssociateAgreement> CreateBaaAsync(BusinessAssociateAgreement baa, CancellationToken ct);

    /// <summary>
    /// Updates an existing Business Associate Agreement.
    /// </summary>
    Task<BusinessAssociateAgreement?> UpdateBaaAsync(BusinessAssociateAgreement baa, CancellationToken ct);

    /// <summary>
    /// Deletes a Business Associate Agreement by ID.
    /// </summary>
    Task<bool> DeleteBaaAsync(Guid baaId, CancellationToken ct);
}
