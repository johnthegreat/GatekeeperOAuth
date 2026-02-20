using System.Text.Json;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// Orchestrates the execution of a named authentication flow, loading its step
/// definitions from the database and driving registered <see cref="IAuthFlowStep"/>
/// implementations in their configured order. Conditions on individual steps are
/// evaluated via <see cref="IExpressionEvaluator"/> before execution.
/// </summary>
public sealed class AuthFlowOrchestrator : IAuthFlowOrchestrator
{
    private readonly GatekeeperDbContext _db;
    private readonly IEnumerable<IAuthFlowStep> _steps;
    private readonly IExpressionEvaluator _expressionEvaluator;
    private readonly IEventPublisher _eventPublisher;
    private readonly ILogger<AuthFlowOrchestrator> _logger;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower
    };

    /// <summary>
    /// Initializes a new instance of <see cref="AuthFlowOrchestrator"/>.
    /// </summary>
    /// <param name="db">The database context for loading auth flow definitions.</param>
    /// <param name="steps">All registered <see cref="IAuthFlowStep"/> implementations.</param>
    /// <param name="expressionEvaluator">Evaluator for step condition expressions.</param>
    /// <param name="eventPublisher">Publisher for domain events.</param>
    /// <param name="logger">Logger for diagnostics.</param>
    public AuthFlowOrchestrator(
        GatekeeperDbContext db,
        IEnumerable<IAuthFlowStep> steps,
        IExpressionEvaluator expressionEvaluator,
        IEventPublisher eventPublisher,
        ILogger<AuthFlowOrchestrator> logger)
    {
        _db = db;
        _steps = steps;
        _expressionEvaluator = expressionEvaluator;
        _eventPublisher = eventPublisher;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<AuthFlowExecutionResult> ExecuteFlowAsync(
        Guid flowId,
        AuthFlowContext context,
        CancellationToken ct)
    {
        AuthFlow flow = await LoadFlowAsync(flowId, ct);

        List<AuthFlowStepDefinition> stepDefinitions = DeserializeSteps(flow.StepsJson, flowId);

        await PublishFlowStartedEventAsync(flow, context, ct);

        _logger.LogInformation(
            "Starting auth flow {FlowId} ({FlowName}) with {StepCount} steps",
            flowId, flow.Name, stepDefinitions.Count);

        return await ExecuteStepsFromIndexAsync(flow, stepDefinitions, 0, context, ct);
    }

    /// <inheritdoc />
    public async Task<AuthFlowExecutionResult> ExecuteNextStepAsync(
        Guid flowId,
        string currentStepId,
        AuthFlowContext context,
        CancellationToken ct)
    {
        AuthFlow flow = await LoadFlowAsync(flowId, ct);

        List<AuthFlowStepDefinition> stepDefinitions = DeserializeSteps(flow.StepsJson, flowId);

        // Parse the current step identifier to find the next step index.
        // The currentStepId is formatted as "{stepIndex}:{stepType}" by this orchestrator.
        int nextStepIndex = ParseStepIndex(currentStepId) + 1;

        _logger.LogInformation(
            "Resuming auth flow {FlowId} from step {CurrentStep}, advancing to index {NextIndex}",
            flowId, currentStepId, nextStepIndex);

        return await ExecuteStepsFromIndexAsync(flow, stepDefinitions, nextStepIndex, context, ct);
    }

    /// <inheritdoc />
    public async Task<AuthFlowDto?> GetDefaultFlowAsync(Guid tenantId, CancellationToken ct)
    {
        AuthFlow? flow = await _db.AuthFlows
            .AsNoTracking()
            .FirstOrDefaultAsync(f => f.TenantId == tenantId && f.IsDefault && f.IsActive, ct);

        if (flow is null)
        {
            _logger.LogDebug("No default auth flow found for tenant {TenantId}", tenantId);
            return null;
        }

        List<AuthFlowStepDefinition> steps = DeserializeSteps(flow.StepsJson, flow.Id);

        return new AuthFlowDto(
            flow.Id,
            flow.Name,
            flow.Description,
            steps,
            flow.IsDefault,
            flow.IsActive);
    }

    // ── Private helpers ─────────────────────────────────────────────

    /// <summary>
    /// Loads an <see cref="AuthFlow"/> from the database by ID.
    /// Throws if the flow does not exist or is not active.
    /// </summary>
    private async Task<AuthFlow> LoadFlowAsync(Guid flowId, CancellationToken ct)
    {
        AuthFlow? flow = await _db.AuthFlows
            .AsNoTracking()
            .FirstOrDefaultAsync(f => f.Id == flowId, ct);

        if (flow is null)
        {
            throw new InvalidOperationException($"Auth flow '{flowId}' not found.");
        }

        if (!flow.IsActive)
        {
            throw new InvalidOperationException($"Auth flow '{flowId}' is not active.");
        }

        return flow;
    }

    /// <summary>
    /// Deserializes the StepsJson column into an ordered list of step definitions.
    /// </summary>
    private static List<AuthFlowStepDefinition> DeserializeSteps(string stepsJson, Guid flowId)
    {
        if (string.IsNullOrWhiteSpace(stepsJson))
        {
            return [];
        }

        try
        {
            List<AuthFlowStepDefinition>? definitions =
                JsonSerializer.Deserialize<List<AuthFlowStepDefinition>>(stepsJson, JsonOptions);

            if (definitions is null)
            {
                return [];
            }

            // Sort by Order to ensure deterministic execution
            definitions.Sort((a, b) => a.Order.CompareTo(b.Order));
            return definitions;
        }
        catch (JsonException ex)
        {
            throw new InvalidOperationException(
                $"Failed to deserialize StepsJson for auth flow '{flowId}': {ex.Message}", ex);
        }
    }

    /// <summary>
    /// Executes steps starting from a given index in the ordered step list.
    /// Returns immediately when a step requires user interaction or when all steps complete.
    /// </summary>
    private async Task<AuthFlowExecutionResult> ExecuteStepsFromIndexAsync(
        AuthFlow flow,
        List<AuthFlowStepDefinition> stepDefinitions,
        int startIndex,
        AuthFlowContext context,
        CancellationToken ct)
    {
        for (int i = startIndex; i < stepDefinitions.Count; i++)
        {
            AuthFlowStepDefinition stepDef = stepDefinitions[i];
            string stepId = FormatStepId(i, stepDef.StepType);

            // Evaluate the condition, if present
            if (!string.IsNullOrWhiteSpace(stepDef.Condition))
            {
                bool shouldExecute = await EvaluateConditionAsync(stepDef.Condition, context, ct);
                if (!shouldExecute)
                {
                    _logger.LogDebug(
                        "Skipping step {StepId} in flow {FlowId} — condition evaluated to false",
                        stepId, flow.Id);
                    continue;
                }
            }

            // Find the matching IAuthFlowStep implementation
            IAuthFlowStep? stepImpl = FindStepImplementation(stepDef.StepType);
            if (stepImpl is null)
            {
                _logger.LogWarning(
                    "No IAuthFlowStep implementation found for step type '{StepType}' in flow {FlowId}",
                    stepDef.StepType, flow.Id);

                await PublishFlowFailedEventAsync(
                    flow, context, $"No implementation for step type '{stepDef.StepType}'", ct);

                return new AuthFlowExecutionResult(
                    false,
                    stepId,
                    null,
                    new Dictionary<string, object>
                    {
                        ["error"] = $"No implementation for step type '{stepDef.StepType}'"
                    });
            }

            // Execute the step
            AuthFlowStepResult stepResult;
            try
            {
                stepResult = await stepImpl.ExecuteAsync(context, ct);
            }
            catch (Exception ex)
            {
                _logger.LogError(
                    ex,
                    "Step {StepId} in flow {FlowId} threw an exception",
                    stepId, flow.Id);

                await PublishFlowFailedEventAsync(flow, context, ex.Message, ct);

                return new AuthFlowExecutionResult(
                    false,
                    stepId,
                    null,
                    new Dictionary<string, object>
                    {
                        ["error"] = $"Step execution failed: {ex.Message}"
                    });
            }

            await PublishStepCompletedEventAsync(flow, stepDef, stepId, stepResult, ct);

            // If the step requires further user interaction (e.g., redirect for MFA)
            if (!stepResult.Success && stepResult.RedirectUri is not null)
            {
                _logger.LogInformation(
                    "Flow {FlowId} paused at step {StepId} — requires user action (redirect)",
                    flow.Id, stepId);

                return new AuthFlowExecutionResult(
                    false,
                    stepId,
                    stepDef.StepType,
                    new Dictionary<string, object>
                    {
                        ["redirect_uri"] = stepResult.RedirectUri,
                        ["step_type"] = stepDef.StepType
                    });
            }

            // If the step failed without a redirect, the flow fails
            if (!stepResult.Success)
            {
                _logger.LogWarning(
                    "Step {StepId} in flow {FlowId} failed: {Error}",
                    stepId, flow.Id, stepResult.Error ?? "Unknown error");

                await PublishFlowFailedEventAsync(
                    flow, context, stepResult.Error ?? "Step failed", ct);

                return new AuthFlowExecutionResult(
                    false,
                    stepId,
                    null,
                    new Dictionary<string, object>
                    {
                        ["error"] = stepResult.Error ?? "Step failed"
                    });
            }

            // Step succeeded — continue to the next step
            _logger.LogDebug(
                "Step {StepId} in flow {FlowId} completed successfully",
                stepId, flow.Id);
        }

        // All steps completed successfully
        _logger.LogInformation("Auth flow {FlowId} ({FlowName}) completed successfully", flow.Id, flow.Name);

        await PublishFlowCompletedEventAsync(flow, context, ct);

        return new AuthFlowExecutionResult(true, null, null, null);
    }

    /// <summary>
    /// Evaluates a condition expression against the current auth flow context.
    /// Returns <c>true</c> if the step should execute, <c>false</c> if it should be skipped.
    /// Evaluation errors are treated as <c>false</c> (fail-secure: skip the step on error).
    /// </summary>
    private async Task<bool> EvaluateConditionAsync(
        string condition,
        AuthFlowContext context,
        CancellationToken ct)
    {
        // Build an ExpressionContext from the AuthFlowContext
        var expressionContext = new ExpressionContext(
            Subject: context.UserId.HasValue
                ? new Dictionary<string, object>
                {
                    ["id"] = context.UserId.Value.ToString(),
                    ["client_id"] = context.ClientId,
                    ["scopes"] = context.Scopes.ToList()
                }
                : new Dictionary<string, object>
                {
                    ["client_id"] = context.ClientId,
                    ["scopes"] = context.Scopes.ToList()
                },
            Resource: null,
            Action: "auth_flow",
            Environment: context.Parameters.ToDictionary(
                kvp => kvp.Key,
                kvp => (object)kvp.Value),
            CustomVariables: context.Claims.ToDictionary(
                kvp => kvp.Key,
                kvp => kvp.Value));

        ExpressionResult result = await _expressionEvaluator.EvaluateAsync(condition, expressionContext, ct);

        if (!result.Success)
        {
            _logger.LogWarning(
                "Condition evaluation failed for expression '{Condition}': {Error}",
                condition, result.Error);
            return false; // Fail-secure: skip step on error
        }

        return result.Value switch
        {
            bool b => b,
            string s => !string.IsNullOrEmpty(s) && !string.Equals(s, "false", StringComparison.OrdinalIgnoreCase),
            null => false,
            _ => true
        };
    }

    /// <summary>
    /// Finds the registered <see cref="IAuthFlowStep"/> implementation matching
    /// the given step type string. Matches by class name convention — the
    /// implementation class name should contain the step type identifier.
    /// </summary>
    private IAuthFlowStep? FindStepImplementation(string stepType)
    {
        // First try exact match by convention: class name starts with or equals "{StepType}"
        // or class name equals "{StepType}Step" or "{StepType}FlowStep"
        foreach (IAuthFlowStep step in _steps)
        {
            string typeName = step.GetType().Name;

            if (string.Equals(typeName, stepType, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(typeName, $"{stepType}Step", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(typeName, $"{stepType}FlowStep", StringComparison.OrdinalIgnoreCase) ||
                typeName.StartsWith(stepType, StringComparison.OrdinalIgnoreCase))
            {
                return step;
            }
        }

        return null;
    }

    /// <summary>
    /// Formats a step identifier that encodes both the index and step type.
    /// Used for round-tripping in <see cref="ExecuteNextStepAsync"/>.
    /// </summary>
    private static string FormatStepId(int index, string stepType)
    {
        return $"{index}:{stepType}";
    }

    /// <summary>
    /// Parses the step index from a step identifier created by <see cref="FormatStepId"/>.
    /// </summary>
    private static int ParseStepIndex(string stepId)
    {
        int colonIndex = stepId.IndexOf(':');
        if (colonIndex < 0)
        {
            throw new InvalidOperationException($"Invalid step identifier format: '{stepId}'");
        }

        string indexStr = stepId[..colonIndex];
        if (!int.TryParse(indexStr, out int index))
        {
            throw new InvalidOperationException($"Invalid step index in identifier: '{stepId}'");
        }

        return index;
    }

    // ── Event publishing ────────────────────────────────────────────

    /// <summary>
    /// Publishes an <see cref="EventType.AuthFlowStarted"/> domain event.
    /// </summary>
    private async Task PublishFlowStartedEventAsync(
        AuthFlow flow, AuthFlowContext context, CancellationToken ct)
    {
        await _eventPublisher.PublishAsync(new DomainEvent(
            Guid.NewGuid(),
            EventType.AuthFlowStarted,
            flow.TenantId,
            ActorType.System,
            context.UserId?.ToString(),
            "AuthFlow",
            flow.Id.ToString(),
            DateTimeOffset.UtcNow,
            null,
            new Dictionary<string, object>
            {
                ["flow_name"] = flow.Name,
                ["client_id"] = context.ClientId,
                ["scopes"] = string.Join(" ", context.Scopes)
            }), ct);
    }

    /// <summary>
    /// Publishes an <see cref="EventType.AuthFlowStepCompleted"/> domain event.
    /// </summary>
    private async Task PublishStepCompletedEventAsync(
        AuthFlow flow,
        AuthFlowStepDefinition stepDef,
        string stepId,
        AuthFlowStepResult stepResult,
        CancellationToken ct)
    {
        await _eventPublisher.PublishAsync(new DomainEvent(
            Guid.NewGuid(),
            EventType.AuthFlowStepCompleted,
            flow.TenantId,
            ActorType.System,
            null,
            "AuthFlowStep",
            stepId,
            DateTimeOffset.UtcNow,
            null,
            new Dictionary<string, object>
            {
                ["flow_id"] = flow.Id.ToString(),
                ["flow_name"] = flow.Name,
                ["step_type"] = stepDef.StepType,
                ["step_order"] = stepDef.Order,
                ["success"] = stepResult.Success
            }), ct);
    }

    /// <summary>
    /// Publishes an <see cref="EventType.AuthFlowCompleted"/> domain event.
    /// </summary>
    private async Task PublishFlowCompletedEventAsync(
        AuthFlow flow, AuthFlowContext context, CancellationToken ct)
    {
        await _eventPublisher.PublishAsync(new DomainEvent(
            Guid.NewGuid(),
            EventType.AuthFlowCompleted,
            flow.TenantId,
            ActorType.System,
            context.UserId?.ToString(),
            "AuthFlow",
            flow.Id.ToString(),
            DateTimeOffset.UtcNow,
            null,
            new Dictionary<string, object>
            {
                ["flow_name"] = flow.Name,
                ["client_id"] = context.ClientId
            }), ct);
    }

    /// <summary>
    /// Publishes an <see cref="EventType.AuthFlowFailed"/> domain event.
    /// </summary>
    private async Task PublishFlowFailedEventAsync(
        AuthFlow flow, AuthFlowContext context, string error, CancellationToken ct)
    {
        await _eventPublisher.PublishAsync(new DomainEvent(
            Guid.NewGuid(),
            EventType.AuthFlowFailed,
            flow.TenantId,
            ActorType.System,
            context.UserId?.ToString(),
            "AuthFlow",
            flow.Id.ToString(),
            DateTimeOffset.UtcNow,
            null,
            new Dictionary<string, object>
            {
                ["flow_name"] = flow.Name,
                ["client_id"] = context.ClientId,
                ["error"] = error
            }), ct);
    }
}
