using System.Text.Json.Serialization;

namespace Gatekeeper.Core.Models.Dtos;

/// <summary>
/// Represents an authentication flow and its ordered step definitions,
/// suitable for transfer over the Admin API.
/// </summary>
/// <param name="Id">Unique identifier of the flow.</param>
/// <param name="Name">Human-readable name, unique within the tenant.</param>
/// <param name="Description">Optional description of when or why the flow is used.</param>
/// <param name="Steps">Ordered list of step definitions that make up this flow.</param>
/// <param name="IsDefault">Whether this is the tenant's default authentication flow.</param>
/// <param name="IsActive">Whether this flow is currently enabled.</param>
public sealed record AuthFlowDto(
    Guid Id,
    string Name,
    string? Description,
    List<AuthFlowStepDefinition> Steps,
    bool IsDefault,
    bool IsActive
);

/// <summary>
/// Describes a single step within an authentication flow definition.
/// Step definitions are stored as JSON inside <c>AuthFlow.StepsJson</c>.
/// </summary>
/// <param name="StepType">
/// The step type identifier (maps to <c>AuthFlowStepType</c> enum values or a custom string).
/// </param>
/// <param name="Order">Execution order within the flow — lower values run first.</param>
/// <param name="Condition">
/// Optional expression (CEL / Simple) that is evaluated to decide whether this step
/// should execute. If null or empty, the step always runs.
/// </param>
/// <param name="Config">
/// Optional key-value configuration passed to the step implementation at runtime
/// (e.g., MFA provider name, webhook URL).
/// </param>
public sealed record AuthFlowStepDefinition(
    string StepType,
    int Order,
    string? Condition,
    Dictionary<string, string>? Config
);

/// <summary>
/// The result returned by <c>IAuthFlowOrchestrator</c> after executing a flow
/// or a single step within a flow.
/// </summary>
/// <param name="Completed">
/// <c>true</c> when all required steps have finished successfully.
/// <c>false</c> when the flow is paused and waiting for user interaction.
/// </param>
/// <param name="CurrentStep">
/// Identifier of the step the flow is currently paused at, if <paramref name="Completed"/> is false.
/// </param>
/// <param name="RequiredAction">
/// Descriptor of the action the client must take to continue (e.g., <c>"mfa_challenge"</c>,
/// <c>"consent"</c>, <c>"certificate_required"</c>).
/// </param>
/// <param name="Context">
/// Arbitrary state that must be round-tripped by the client and passed back on the
/// next <c>ExecuteNextStepAsync</c> call. Never contains secrets.
/// </param>
public sealed record AuthFlowExecutionResult(
    bool Completed,
    string? CurrentStep,
    string? RequiredAction,
    Dictionary<string, object>? Context
);
