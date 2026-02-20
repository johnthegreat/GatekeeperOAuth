using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Manages external HTTP callout definitions and executes callouts
/// during authentication flows at configured trigger points.
/// </summary>
public interface IExternalCalloutService
{
    /// <summary>
    /// Executes a single external callout with the given payload.
    /// Implements timeout enforcement, retry with exponential backoff,
    /// and fire-and-forget for async callouts.
    /// </summary>
    /// <param name="callout">The callout definition containing URL, timeout, and retry configuration.</param>
    /// <param name="payload">The payload object to serialize as JSON and send.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The result of the callout execution including status code, response, and duration.</returns>
    Task<ExternalCalloutResult> ExecuteAsync(ExternalCalloutDefinition callout, object payload, CancellationToken ct);

    /// <summary>
    /// Finds all active callout definitions for the specified trigger point
    /// and executes them. Synchronous callouts are awaited; async callouts
    /// are fire-and-forget.
    /// </summary>
    /// <param name="triggerPoint">The trigger point to match (e.g., PreToken, PostLogin).</param>
    /// <param name="payload">The payload object to send to each callout.</param>
    /// <param name="ct">Cancellation token.</param>
    Task ExecuteAllForTriggerAsync(string triggerPoint, object payload, CancellationToken ct);

    /// <summary>
    /// Lists all callout definitions for the specified tenant.
    /// </summary>
    /// <param name="tenantId">The tenant ID to filter by (null for system-wide callouts).</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>A list of callout definitions.</returns>
    Task<List<ExternalCalloutDefinition>> ListAsync(Guid? tenantId, CancellationToken ct);

    /// <summary>
    /// Creates a new callout definition and persists it.
    /// </summary>
    /// <param name="definition">The callout definition to create.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The created callout definition with its generated ID.</returns>
    Task<ExternalCalloutDefinition> CreateAsync(ExternalCalloutDefinition definition, CancellationToken ct);

    /// <summary>
    /// Deletes a callout definition by ID.
    /// </summary>
    /// <param name="id">The ID of the callout definition to delete.</param>
    /// <param name="ct">Cancellation token.</param>
    Task DeleteAsync(Guid id, CancellationToken ct);
}
