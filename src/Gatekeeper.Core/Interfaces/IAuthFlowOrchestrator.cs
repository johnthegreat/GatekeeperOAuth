using Gatekeeper.Core.Models.Dtos;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Orchestrates the execution of a named authentication flow, driving
/// <see cref="IAuthFlowStep"/> implementations in their configured order
/// and managing flow state between client round-trips.
/// </summary>
public interface IAuthFlowOrchestrator
{
    /// <summary>
    /// Starts executing the specified authentication flow from its first step.
    /// Returns immediately when a step requires user interaction (e.g., MFA challenge,
    /// consent prompt) or when all steps complete.
    /// </summary>
    /// <param name="flowId">The unique identifier of the <c>AuthFlow</c> to execute.</param>
    /// <param name="context">
    /// The current authentication context, including user identity, client, scopes,
    /// and any claims already collected.
    /// </param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>
    /// An <see cref="AuthFlowExecutionResult"/> indicating whether the flow completed
    /// or is paused, along with the required action and round-trip state.
    /// </returns>
    Task<AuthFlowExecutionResult> ExecuteFlowAsync(
        Guid flowId,
        AuthFlowContext context,
        CancellationToken ct);

    /// <summary>
    /// Resumes a paused authentication flow at the step identified by <paramref name="currentStepId"/>.
    /// Validates the completed step's outcome and advances to the next eligible step.
    /// </summary>
    /// <param name="flowId">The unique identifier of the <c>AuthFlow</c> being executed.</param>
    /// <param name="currentStepId">
    /// The step identifier that was previously returned in <see cref="AuthFlowExecutionResult.CurrentStep"/>.
    /// </param>
    /// <param name="context">
    /// The updated authentication context, including any inputs provided by the user
    /// to satisfy the current step (e.g., OTP code, consent decision).
    /// </param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>
    /// An <see cref="AuthFlowExecutionResult"/> for the next step or a completed result
    /// if no further steps remain.
    /// </returns>
    Task<AuthFlowExecutionResult> ExecuteNextStepAsync(
        Guid flowId,
        string currentStepId,
        AuthFlowContext context,
        CancellationToken ct);

    /// <summary>
    /// Retrieves the default authentication flow configured for the given tenant.
    /// Returns <c>null</c> if no default flow is registered.
    /// </summary>
    /// <param name="tenantId">The tenant to look up the default flow for.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The default <see cref="AuthFlowDto"/>, or <c>null</c> if none is configured.</returns>
    Task<AuthFlowDto?> GetDefaultFlowAsync(Guid tenantId, CancellationToken ct);
}
