using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Executes a hook by sending an HTTP request to the hook's configured URL
/// and returning the result of the execution.
/// </summary>
public interface IHookExecutor
{
    /// <summary>
    /// Executes the given hook definition with the specified payload.
    /// Handles retries, HMAC signing, and execution logging.
    /// </summary>
    /// <param name="hook">The hook definition containing URL, secret, and retry configuration.</param>
    /// <param name="payload">The event payload to send to the hook endpoint.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The result of the hook execution including status code, response, and duration.</returns>
    Task<HookExecutionResult> ExecuteAsync(HookDefinition hook, HookPayload payload, CancellationToken ct);
}
