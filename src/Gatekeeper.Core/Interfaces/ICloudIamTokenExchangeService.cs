using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Exchanges Gatekeeper access tokens for cloud-native IAM credentials
/// (AWS STS, Azure AD, GCP Workload Identity Federation).
/// </summary>
public interface ICloudIamTokenExchangeService
{
    /// <summary>
    /// Exchanges a Gatekeeper access token for cloud-native credentials.
    /// </summary>
    /// <param name="request">The exchange request containing the subject token and target provider.</param>
    /// <param name="clientId">The authenticated client ID making the request.</param>
    /// <param name="tenantId">The tenant context.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The exchange result with cloud credentials or error.</returns>
    Task<CloudIamExchangeResult> ExchangeAsync(
        CloudIamExchangeRequest request,
        Guid clientId,
        Guid tenantId,
        CancellationToken ct);

    /// <summary>
    /// Gets all trust relationships for a client.
    /// </summary>
    Task<IReadOnlyList<CloudIamTrustRelationship>> GetTrustRelationshipsAsync(
        Guid clientId, Guid tenantId, CancellationToken ct);

    /// <summary>
    /// Creates a new trust relationship.
    /// </summary>
    Task<CloudIamTrustRelationship> CreateTrustRelationshipAsync(
        CloudIamTrustRelationship trust, CancellationToken ct);

    /// <summary>
    /// Updates an existing trust relationship.
    /// </summary>
    Task<CloudIamTrustRelationship?> UpdateTrustRelationshipAsync(
        CloudIamTrustRelationship trust, CancellationToken ct);

    /// <summary>
    /// Deletes a trust relationship.
    /// </summary>
    Task<bool> DeleteTrustRelationshipAsync(Guid id, Guid tenantId, CancellationToken ct);
}
