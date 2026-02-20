using Gatekeeper.Core.Models.Dtos;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Custom authentication pipeline step. Phase 5+, interface defined in Phase 1.
/// </summary>
public interface IAuthFlowStep
{
    /// <summary>
    /// Execution order within the pipeline (lower = earlier).
    /// </summary>
    int Order { get; }

    /// <summary>
    /// Executes this step in the authentication flow.
    /// </summary>
    Task<AuthFlowStepResult> ExecuteAsync(AuthFlowContext context, CancellationToken ct);
}
