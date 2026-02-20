using Gatekeeper.Core.Models.Dtos;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Dynamic Client Registration service per RFC 7591 and RFC 7592.
/// Handles client registration, read, update, delete, and software statement validation.
/// </summary>
public interface IDynamicClientRegistrationService
{
    /// <summary>
    /// Registers a new client from a DCR request (RFC 7591 §3.1).
    /// Validates metadata fields, optional software_statement JWT, and optional initial access token.
    /// </summary>
    /// <param name="request">The client registration request containing metadata.</param>
    /// <param name="initialAccessToken">Optional initial access token for gated registration.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The registration response containing the client_id, optional secret, and all registered metadata.</returns>
    Task<DcrRegistrationResponse> RegisterAsync(DcrRegistrationRequest request, string? initialAccessToken, CancellationToken ct = default);

    /// <summary>
    /// Reads client configuration via registration_access_token (RFC 7592 §2.1).
    /// </summary>
    /// <param name="clientId">The OAuth client_id of the registered client.</param>
    /// <param name="registrationAccessToken">The bearer token presented by the client.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The current client registration metadata.</returns>
    Task<DcrRegistrationResponse> ReadAsync(string clientId, string registrationAccessToken, CancellationToken ct = default);

    /// <summary>
    /// Updates client configuration via registration_access_token (RFC 7592 §2.2).
    /// </summary>
    /// <param name="clientId">The OAuth client_id of the registered client.</param>
    /// <param name="registrationAccessToken">The bearer token presented by the client.</param>
    /// <param name="request">The updated client metadata.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The updated client registration metadata.</returns>
    Task<DcrRegistrationResponse> UpdateAsync(string clientId, string registrationAccessToken, DcrRegistrationRequest request, CancellationToken ct = default);

    /// <summary>
    /// Deletes a dynamically registered client via registration_access_token (RFC 7592 §2.3).
    /// </summary>
    /// <param name="clientId">The OAuth client_id of the registered client.</param>
    /// <param name="registrationAccessToken">The bearer token presented by the client.</param>
    /// <param name="ct">Cancellation token.</param>
    Task DeleteAsync(string clientId, string registrationAccessToken, CancellationToken ct = default);

    /// <summary>
    /// Validates a software_statement JWT (RFC 7591 §2.3).
    /// Verifies signature against configured trusted issuers and extracts metadata claims.
    /// </summary>
    /// <param name="softwareStatement">The compact-serialized JWT software statement.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The validated claims extracted from the software statement, or null if validation fails.</returns>
    Task<SoftwareStatementClaims?> ValidateSoftwareStatementAsync(string softwareStatement, CancellationToken ct = default);
}
