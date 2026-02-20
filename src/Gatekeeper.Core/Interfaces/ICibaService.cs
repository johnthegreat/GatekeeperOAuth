using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Orchestrates the full lifecycle of a CIBA (Client-Initiated Backchannel
/// Authentication) request: initiation, status checking, approval/denial,
/// and token-issuance consumption.
/// </summary>
public interface ICibaService
{
    /// <summary>
    /// Validates and records a new backchannel authentication request from a client.
    /// Resolves the end-user identity hint, persists the <see cref="CibaAuthRequest"/>,
    /// and triggers delivery of the authentication challenge to the user's device.
    /// </summary>
    /// <param name="clientId">The authenticated OAuth 2.0 client making the request.</param>
    /// <param name="request">The parsed BC-Authorize request parameters.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>
    /// A <see cref="CibaAuthenticationResponse"/> containing the <c>auth_req_id</c>
    /// and expiry for the client to use when polling or receiving notifications.
    /// </returns>
    /// <exception cref="InvalidOperationException">
    /// Thrown when the request is invalid (unknown user hint, missing required parameters,
    /// unsupported scope, etc.).
    /// </exception>
    Task<CibaAuthenticationResponse> InitiateAsync(Guid clientId, CibaAuthenticationRequest request, CancellationToken ct);

    /// <summary>
    /// Returns the current <see cref="CibaRequestStatus"/> for the given <c>auth_req_id</c>.
    /// Used by the token endpoint to determine the appropriate response for polling clients.
    /// </summary>
    /// <param name="authReqId">The opaque <c>auth_req_id</c> returned during initiation.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The current <see cref="CibaRequestStatus"/> of the request.</returns>
    Task<CibaRequestStatus> GetStatusAsync(string authReqId, CancellationToken ct);

    /// <summary>
    /// Records the end-user's approval of the backchannel authentication request
    /// and transitions the request status to <see cref="CibaRequestStatus.Approved"/>.
    /// For ping mode, triggers a notification to the client's notification endpoint.
    /// </summary>
    /// <param name="authReqId">The opaque <c>auth_req_id</c> to approve.</param>
    /// <param name="userId">The identifier of the user who approved the request.</param>
    /// <param name="ct">Cancellation token.</param>
    Task ApproveAsync(string authReqId, Guid userId, CancellationToken ct);

    /// <summary>
    /// Records the end-user's denial of the backchannel authentication request
    /// and transitions the request status to <see cref="CibaRequestStatus.Denied"/>.
    /// For ping mode, triggers a denial notification to the client's notification endpoint.
    /// </summary>
    /// <param name="authReqId">The opaque <c>auth_req_id</c> to deny.</param>
    /// <param name="ct">Cancellation token.</param>
    Task DenyAsync(string authReqId, CancellationToken ct);

    /// <summary>
    /// Atomically marks the request as <see cref="CibaRequestStatus.Consumed"/> and
    /// returns it for token issuance. This is a one-time operation; subsequent calls
    /// for the same <c>auth_req_id</c> must return <c>null</c>.
    /// </summary>
    /// <remarks>
    /// The implementation must perform this check-and-mark atomically to prevent
    /// token replay attacks on the CIBA token endpoint.
    /// </remarks>
    /// <param name="authReqId">The opaque <c>auth_req_id</c> to consume.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>
    /// The consumed <see cref="CibaAuthRequest"/> (to supply claims for token issuance),
    /// or <c>null</c> if the request was not in an <see cref="CibaRequestStatus.Approved"/> state
    /// or has already been consumed.
    /// </returns>
    Task<CibaAuthRequest?> ConsumeAsync(string authReqId, CancellationToken ct);
}
