using Gatekeeper.Core.Models;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Manages user consent grants to OAuth clients for specific scopes.
/// </summary>
public interface IConsentService
{
    /// <summary>Gets an active consent record for a user-client pair.</summary>
    Task<Consent?> GetConsentAsync(Guid userId, Guid clientId, CancellationToken ct);

    /// <summary>Grants consent for a user to a client for the specified scopes.</summary>
    Task<Consent> GrantConsentAsync(Guid userId, Guid clientId, IEnumerable<string> scopes, CancellationToken ct);

    /// <summary>Updates the granted scopes on an existing consent.</summary>
    Task<Consent> UpdateConsentAsync(Guid consentId, IEnumerable<string> scopes, CancellationToken ct);

    /// <summary>Revokes consent for a user-client pair.</summary>
    Task RevokeConsentAsync(Guid userId, Guid clientId, CancellationToken ct);

    /// <summary>Checks whether the user has consented to all requested scopes for a client.</summary>
    Task<bool> HasConsentForScopesAsync(Guid userId, Guid clientId, IEnumerable<string> scopes, CancellationToken ct);

    /// <summary>Lists all consents (active and revoked) for a user.</summary>
    Task<IReadOnlyList<Consent>> ListUserConsentsAsync(Guid userId, CancellationToken ct);

    /// <summary>Revokes a specific consent by ID and optionally revokes associated tokens.</summary>
    Task RevokeConsentByIdAsync(Guid consentId, bool revokeTokens, CancellationToken ct);
}
