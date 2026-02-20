using Gatekeeper.Core.Models;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Handles back-channel logout token generation and delivery (RFC 8959).
/// </summary>
public interface IBackChannelLogoutService
{
    /// <summary>
    /// Creates a signed logout token (JWT) for a user's session.
    /// Logout token contains sid (session ID), sub (user ID), and events claim.
    /// </summary>
    /// <param name="userId">User ID (sub claim).</param>
    /// <param name="sessionId">Session ID (sid claim, optional).</param>
    /// <param name="clientId">OAuth client_id string.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>Signed logout token (JWT).</returns>
    Task<string> CreateLogoutTokenAsync(
        Guid userId,
        string? sessionId,
        string clientId,
        CancellationToken ct);

    /// <summary>
    /// Dispatches logout tokens to all clients with registered back-channel logout URIs.
    /// For each client in the session, POST the logout token to their backchannel_logout_uri.
    /// </summary>
    /// <param name="sessionId">Session ID to logout.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>Task representing the async operation.</returns>
    Task DispatchLogoutTokensAsync(string sessionId, CancellationToken ct);
}
