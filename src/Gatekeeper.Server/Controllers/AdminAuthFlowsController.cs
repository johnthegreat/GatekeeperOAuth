using System.Text.Json;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Admin endpoints for managing custom authentication flow definitions.
/// All endpoints require the admin API key.
/// </summary>
[ApiController]
[Route("api/v1/admin/auth-flows")]
public sealed class AdminAuthFlowsController : ControllerBase
{
    private readonly GatekeeperDbContext _db;
    private readonly IAuthFlowOrchestrator _orchestrator;
    private readonly ITenantProvider _tenantProvider;
    private readonly IEventPublisher _eventPublisher;

    /// <summary>
    /// Initializes a new instance of <see cref="AdminAuthFlowsController"/>.
    /// </summary>
    public AdminAuthFlowsController(
        GatekeeperDbContext db,
        IAuthFlowOrchestrator orchestrator,
        ITenantProvider tenantProvider,
        IEventPublisher eventPublisher)
    {
        _db = db;
        _orchestrator = orchestrator;
        _tenantProvider = tenantProvider;
        _eventPublisher = eventPublisher;
    }

    // ── Flow CRUD ──────────────────────────────────────────────────

    /// <summary>
    /// Lists all authentication flows for the current tenant.
    /// </summary>
    [HttpGet]
    public async Task<IActionResult> ListFlows(CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        List<AuthFlow> flows = await _db.AuthFlows
            .Where(f => f.TenantId == tenantId)
            .OrderByDescending(f => f.CreatedAt)
            .ToListAsync(ct);

        return Ok(flows.Select(MapFlowResponse));
    }

    /// <summary>
    /// Gets an authentication flow by ID.
    /// </summary>
    [HttpGet("{id:guid}")]
    public async Task<IActionResult> GetFlow(Guid id, CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        AuthFlow? flow = await _db.AuthFlows
            .FirstOrDefaultAsync(f => f.Id == id && f.TenantId == tenantId, ct);

        if (flow is null)
            return NotFound(ProblemDetailsFor("Authentication flow not found."));

        return Ok(MapFlowResponse(flow));
    }

    /// <summary>
    /// Creates a new authentication flow.
    /// </summary>
    [HttpPost]
    public async Task<IActionResult> CreateFlow(
        [FromBody] CreateAuthFlowRequest request, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(request.Name))
            return BadRequest(ProblemDetailsFor("name is required."));

        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        DateTimeOffset now = DateTimeOffset.UtcNow;

        // Validate steps JSON if provided
        string stepsJson = "[]";
        if (request.Steps is { Count: > 0 })
        {
            stepsJson = JsonSerializer.Serialize(request.Steps, JsonOptions);
        }

        // If this flow is set as default, clear existing default
        if (request.IsDefault == true)
        {
            await ClearDefaultFlowAsync(tenantId, ct);
        }

        var flow = new AuthFlow
        {
            Id = Guid.NewGuid(),
            TenantId = tenantId,
            Name = request.Name,
            Description = request.Description,
            StepsJson = stepsJson,
            IsDefault = request.IsDefault ?? false,
            IsActive = request.IsActive ?? true,
            CreatedAt = now,
            UpdatedAt = now
        };

        _db.AuthFlows.Add(flow);
        await _db.SaveChangesAsync(ct);

        await _eventPublisher.PublishAsync(new Core.Events.DomainEvent(
            Id: Guid.NewGuid(),
            EventType: Core.Constants.EventType.AuthFlowStarted,
            TenantId: tenantId != Guid.Empty ? tenantId : null,
            ActorType: Core.Constants.ActorType.System,
            ActorId: null,
            TargetType: "AuthFlow",
            TargetId: flow.Id.ToString(),
            Timestamp: DateTimeOffset.UtcNow,
            CorrelationId: null,
            Data: new Dictionary<string, object>
            {
                ["description"] = $"Authentication flow created: {flow.Name}"
            }
        ), ct);

        return CreatedAtAction(
            nameof(GetFlow),
            new { id = flow.Id },
            MapFlowResponse(flow));
    }

    /// <summary>
    /// Updates an authentication flow's metadata and step definitions.
    /// </summary>
    [HttpPut("{id:guid}")]
    public async Task<IActionResult> UpdateFlow(
        Guid id, [FromBody] UpdateAuthFlowRequest request, CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        AuthFlow? flow = await _db.AuthFlows
            .FirstOrDefaultAsync(f => f.Id == id && f.TenantId == tenantId, ct);

        if (flow is null)
            return NotFound(ProblemDetailsFor("Authentication flow not found."));

        if (request.Name is not null) flow.Name = request.Name;
        if (request.Description is not null) flow.Description = request.Description;
        if (request.IsActive.HasValue) flow.IsActive = request.IsActive.Value;

        if (request.Steps is not null)
        {
            flow.StepsJson = JsonSerializer.Serialize(request.Steps, JsonOptions);
        }

        if (request.IsDefault == true && !flow.IsDefault)
        {
            await ClearDefaultFlowAsync(tenantId, ct);
            flow.IsDefault = true;
        }
        else if (request.IsDefault == false)
        {
            flow.IsDefault = false;
        }

        flow.UpdatedAt = DateTimeOffset.UtcNow;
        await _db.SaveChangesAsync(ct);

        return Ok(MapFlowResponse(flow));
    }

    /// <summary>
    /// Deletes an authentication flow.
    /// </summary>
    [HttpDelete("{id:guid}")]
    public async Task<IActionResult> DeleteFlow(Guid id, CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        AuthFlow? flow = await _db.AuthFlows
            .FirstOrDefaultAsync(f => f.Id == id && f.TenantId == tenantId, ct);

        if (flow is null)
            return NotFound(ProblemDetailsFor("Authentication flow not found."));

        _db.AuthFlows.Remove(flow);
        await _db.SaveChangesAsync(ct);

        return NoContent();
    }

    // ── Steps Management ───────────────────────────────────────────

    /// <summary>
    /// Gets the ordered step definitions for a flow.
    /// </summary>
    [HttpGet("{id:guid}/steps")]
    public async Task<IActionResult> GetSteps(Guid id, CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        AuthFlow? flow = await _db.AuthFlows
            .FirstOrDefaultAsync(f => f.Id == id && f.TenantId == tenantId, ct);

        if (flow is null)
            return NotFound(ProblemDetailsFor("Authentication flow not found."));

        List<AuthFlowStepDefinition> steps = DeserializeSteps(flow.StepsJson);
        return Ok(steps.OrderBy(s => s.Order));
    }

    /// <summary>
    /// Replaces all step definitions for a flow (reorder/update).
    /// </summary>
    [HttpPut("{id:guid}/steps")]
    public async Task<IActionResult> UpdateSteps(
        Guid id, [FromBody] List<AuthFlowStepDefinition> steps, CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        AuthFlow? flow = await _db.AuthFlows
            .FirstOrDefaultAsync(f => f.Id == id && f.TenantId == tenantId, ct);

        if (flow is null)
            return NotFound(ProblemDetailsFor("Authentication flow not found."));

        flow.StepsJson = JsonSerializer.Serialize(steps, JsonOptions);
        flow.UpdatedAt = DateTimeOffset.UtcNow;
        await _db.SaveChangesAsync(ct);

        return Ok(steps.OrderBy(s => s.Order));
    }

    // ── Dry-Run Validation ─────────────────────────────────────────

    /// <summary>
    /// Performs a dry-run validation of a flow's step definitions
    /// without executing any steps or modifying state.
    /// </summary>
    [HttpPost("{id:guid}/test")]
    public async Task<IActionResult> TestFlow(Guid id, CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        AuthFlow? flow = await _db.AuthFlows
            .FirstOrDefaultAsync(f => f.Id == id && f.TenantId == tenantId, ct);

        if (flow is null)
            return NotFound(ProblemDetailsFor("Authentication flow not found."));

        List<AuthFlowStepDefinition> steps = DeserializeSteps(flow.StepsJson);

        // Validate step definitions
        List<string> warnings = [];

        if (steps.Count == 0)
        {
            warnings.Add("Flow has no steps defined.");
        }

        // Check for duplicate order values
        var orderValues = steps.Select(s => s.Order).ToList();
        if (orderValues.Count != orderValues.Distinct().Count())
        {
            warnings.Add("Duplicate step order values detected. Steps may not execute in the intended order.");
        }

        // Check for known step types
        var knownStepTypes = Enum.GetNames<Core.Constants.AuthFlowStepType>()
            .Select(n => n.ToLowerInvariant())
            .ToHashSet();

        foreach (var step in steps)
        {
            if (!knownStepTypes.Contains(step.StepType.ToLowerInvariant()) &&
                !step.StepType.StartsWith("custom:", StringComparison.OrdinalIgnoreCase))
            {
                warnings.Add($"Step type '{step.StepType}' is not a known built-in type.");
            }
        }

        return Ok(new
        {
            flow_id = flow.Id,
            flow_name = flow.Name,
            step_count = steps.Count,
            is_valid = warnings.Count == 0,
            warnings
        });
    }

    // ── Helpers ─────────────────────────────────────────────────────

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        WriteIndented = false
    };

    private static List<AuthFlowStepDefinition> DeserializeSteps(string stepsJson)
    {
        try
        {
            return JsonSerializer.Deserialize<List<AuthFlowStepDefinition>>(stepsJson, JsonOptions) ?? [];
        }
        catch (JsonException)
        {
            return [];
        }
    }

    private async Task ClearDefaultFlowAsync(Guid tenantId, CancellationToken ct)
    {
        List<AuthFlow> defaults = await _db.AuthFlows
            .Where(f => f.TenantId == tenantId && f.IsDefault)
            .ToListAsync(ct);

        foreach (AuthFlow f in defaults)
        {
            f.IsDefault = false;
        }
    }

    private static object MapFlowResponse(AuthFlow flow)
    {
        List<AuthFlowStepDefinition> steps = DeserializeSteps(flow.StepsJson);
        return new
        {
            id = flow.Id,
            name = flow.Name,
            description = flow.Description,
            steps,
            is_default = flow.IsDefault,
            is_active = flow.IsActive,
            created_at = flow.CreatedAt,
            updated_at = flow.UpdatedAt
        };
    }

    private static object ProblemDetailsFor(string detail) => new
    {
        type = "https://tools.ietf.org/html/rfc7807",
        title = "An error occurred",
        detail
    };
}

// ── Request DTOs ──────────────────────────────────────────────────────

/// <summary>Request to create an authentication flow.</summary>
public sealed record CreateAuthFlowRequest
{
    /// <summary>Human-readable name for the flow. Required.</summary>
    public string Name { get; init; } = string.Empty;
    /// <summary>Optional description.</summary>
    public string? Description { get; init; }
    /// <summary>Ordered step definitions.</summary>
    public List<AuthFlowStepDefinition>? Steps { get; init; }
    /// <summary>Whether this is the tenant's default flow.</summary>
    public bool? IsDefault { get; init; }
    /// <summary>Whether this flow is active. Defaults to true.</summary>
    public bool? IsActive { get; init; }
}

/// <summary>Request to update an authentication flow.</summary>
public sealed record UpdateAuthFlowRequest
{
    /// <summary>Human-readable name.</summary>
    public string? Name { get; init; }
    /// <summary>Optional description.</summary>
    public string? Description { get; init; }
    /// <summary>Replacement step definitions.</summary>
    public List<AuthFlowStepDefinition>? Steps { get; init; }
    /// <summary>Whether this is the tenant's default flow.</summary>
    public bool? IsDefault { get; init; }
    /// <summary>Whether this flow is active.</summary>
    public bool? IsActive { get; init; }
}
