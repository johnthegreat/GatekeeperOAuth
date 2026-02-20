using Gatekeeper.Core.Models;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Delivers asynchronous CIBA result notifications to the client's registered
/// notification endpoint. Used in ping and push delivery modes.
/// </summary>
public interface ICibaNotificationProvider
{
    /// <summary>
    /// Sends an approval notification to the client's notification endpoint.
    /// </summary>
    /// <remarks>
    /// For ping mode: sends a minimal ping payload containing the <c>auth_req_id</c>
    /// so the client knows to poll the token endpoint for tokens.
    /// For push mode: sends the complete token set directly to the client's endpoint.
    /// Implementations must authenticate outbound requests using the
    /// <c>ClientNotificationToken</c> stored on the request.
    /// </remarks>
    /// <param name="request">The approved CIBA request to notify the client about.</param>
    /// <param name="ct">Cancellation token.</param>
    Task NotifyApprovedAsync(CibaAuthRequest request, CancellationToken ct);

    /// <summary>
    /// Sends a denial notification to the client's notification endpoint.
    /// </summary>
    /// <remarks>
    /// Notifies the client that the end-user has denied the authentication request,
    /// so the client can stop polling (poll mode) or update its UI accordingly.
    /// The notification payload must include <c>error: "access_denied"</c> per
    /// the CIBA Core specification.
    /// </remarks>
    /// <param name="request">The denied CIBA request to notify the client about.</param>
    /// <param name="ct">Cancellation token.</param>
    Task NotifyDeniedAsync(CibaAuthRequest request, CancellationToken ct);
}
