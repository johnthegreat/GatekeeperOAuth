using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// CIBA notification provider for poll mode. In poll mode, the authorization
/// server does not push notifications to the client. Instead, the client is
/// expected to poll the token endpoint using the <c>auth_req_id</c> until the
/// request is resolved (approved, denied, or expired). This implementation
/// simply logs the event for observability.
/// </summary>
public sealed class CibaPollNotificationProvider : ICibaNotificationProvider
{
    private readonly ILogger<CibaPollNotificationProvider> _logger;

    /// <summary>
    /// Initializes a new instance of the <see cref="CibaPollNotificationProvider"/> class.
    /// </summary>
    /// <param name="logger">The logger instance for structured logging.</param>
    public CibaPollNotificationProvider(ILogger<CibaPollNotificationProvider> logger)
    {
        _logger = logger;
    }

    /// <inheritdoc />
    /// <remarks>
    /// Poll mode is a no-op for approval notifications. The client will discover the
    /// approval on its next poll to the token endpoint. This method logs the event
    /// for audit trail purposes only.
    /// </remarks>
    public Task NotifyApprovedAsync(CibaAuthRequest request, CancellationToken ct)
    {
        _logger.LogInformation(
            "CIBA poll mode: request approved for client {ClientId}, auth_req_id will be resolved on next client poll",
            request.ClientId);

        return Task.CompletedTask;
    }

    /// <inheritdoc />
    /// <remarks>
    /// Poll mode is a no-op for denial notifications. The client will discover the
    /// denial (via <c>access_denied</c> error) on its next poll to the token endpoint.
    /// This method logs the event for audit trail purposes only.
    /// </remarks>
    public Task NotifyDeniedAsync(CibaAuthRequest request, CancellationToken ct)
    {
        _logger.LogInformation(
            "CIBA poll mode: request denied for client {ClientId}, auth_req_id will return access_denied on next client poll",
            request.ClientId);

        return Task.CompletedTask;
    }
}
