namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Invokes an external serverless function (AWS Lambda, Azure Function, or
/// generic webhook) in response to a domain event.
/// </summary>
public interface IServerlessTrigger
{
    /// <summary>
    /// Unique type identifier for this trigger (e.g., "Lambda", "AzureFunction", "Webhook").
    /// </summary>
    string TriggerType { get; }

    /// <summary>
    /// Fires the serverless trigger with the specified event payload.
    /// Implementations should be fire-and-forget with automatic retry.
    /// </summary>
    /// <param name="endpointUrl">The URL or ARN of the target function.</param>
    /// <param name="eventPayload">Serialised JSON event payload.</param>
    /// <param name="headers">Optional headers to include in the invocation.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The invocation result including status and any response body.</returns>
    Task<TriggerInvocationResult> InvokeAsync(
        string endpointUrl,
        string eventPayload,
        IDictionary<string, string>? headers,
        CancellationToken ct);
}

/// <summary>
/// Result of a serverless trigger invocation.
/// </summary>
/// <param name="Success">Whether the invocation completed successfully.</param>
/// <param name="StatusCode">HTTP status code returned (if applicable).</param>
/// <param name="ResponseBody">Optional response body from the function.</param>
/// <param name="ErrorMessage">Error message if the invocation failed.</param>
public sealed record TriggerInvocationResult(
    bool Success,
    int? StatusCode,
    string? ResponseBody,
    string? ErrorMessage);
