using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Infrastructure.Services;
using Microsoft.AspNetCore.Mvc;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Policy engine API for ABAC/PBAC evaluation and policy management.
/// Evaluation endpoint is available to authenticated clients.
/// Admin CRUD endpoints require X-Api-Key authentication.
/// Errors use RFC 7807 Problem Details format.
/// </summary>
[ApiController]
public sealed class PolicyController : ControllerBase
{
    private readonly IPolicyEvaluator _evaluator;
    private readonly IPolicyStore _store;
    private readonly IEventPublisher _eventPublisher;
    private readonly ITenantProvider _tenantProvider;

    /// <summary>
    /// Initializes a new instance of <see cref="PolicyController"/>.
    /// </summary>
    public PolicyController(
        IPolicyEvaluator evaluator,
        IPolicyStore store,
        IEventPublisher eventPublisher,
        ITenantProvider tenantProvider)
    {
        _evaluator = evaluator;
        _store = store;
        _eventPublisher = eventPublisher;
        _tenantProvider = tenantProvider;
    }

    // ── Evaluation ────────────────────────────────────────────────

    /// <summary>
    /// Evaluates ABAC policies against the provided request context.
    /// </summary>
    [HttpPost("api/v1/policies/evaluate")]
    public async Task<IActionResult> Evaluate(
        [FromBody] PolicyEvaluationRequest request, CancellationToken ct)
    {
        PolicyEvaluationResult result = await _evaluator.EvaluateAsync(request, ct);
        return Ok(result);
    }

    // ── Policy Set CRUD ───────────────────────────────────────────

    /// <summary>Lists policy sets with pagination.</summary>
    [HttpGet("api/v1/admin/policies")]
    public async Task<IActionResult> ListPolicySets(
        [FromQuery] int page = 1,
        [FromQuery] int pageSize = 25,
        CancellationToken ct = default)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        IReadOnlyList<PolicySet> policySets = await _store.ListPolicySetsAsync(tenantId, page, pageSize, ct);
        return Ok(policySets.Select(MapPolicySetToResponse));
    }

    /// <summary>Creates a new policy set.</summary>
    [HttpPost("api/v1/admin/policies")]
    public async Task<IActionResult> CreatePolicySet(
        [FromBody] CreatePolicySetRequest request, CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        if (string.IsNullOrWhiteSpace(request.Name))
            return BadRequest(ProblemDetailsFor(400, "Policy set name is required."));

        string[] validAlgorithms = ["DenyOverrides", "AllowOverrides", "FirstApplicable"];
        if (!string.IsNullOrWhiteSpace(request.CombiningAlgorithm) &&
            !validAlgorithms.Contains(request.CombiningAlgorithm))
        {
            return BadRequest(ProblemDetailsFor(400,
                $"Invalid combining algorithm. Must be one of: {string.Join(", ", validAlgorithms)}"));
        }

        var policySet = new PolicySet
        {
            TenantId = tenantId,
            Name = request.Name,
            Description = request.Description,
            CombiningAlgorithm = request.CombiningAlgorithm ?? "DenyOverrides",
            IsActive = request.IsActive ?? true
        };

        PolicySet created = await _store.CreatePolicySetAsync(policySet, ct);

        InvalidateEvaluatorCache(tenantId);

        await PublishPolicyEventAsync(EventType.PolicyCreated, tenantId, created.Id.ToString(), ct);

        return CreatedAtAction(
            nameof(GetPolicySet),
            new { id = created.Id },
            MapPolicySetToResponse(created));
    }

    /// <summary>Gets a policy set by ID, including its rules.</summary>
    [HttpGet("api/v1/admin/policies/{id:guid}")]
    public async Task<IActionResult> GetPolicySet(Guid id, CancellationToken ct)
    {
        PolicySet? policySet = await _store.GetPolicySetByIdAsync(id, ct);
        if (policySet is null)
            return NotFound(ProblemDetailsFor(404, "Policy set not found."));

        return Ok(MapPolicySetToResponse(policySet));
    }

    /// <summary>Updates a policy set.</summary>
    [HttpPut("api/v1/admin/policies/{id:guid}")]
    public async Task<IActionResult> UpdatePolicySet(
        Guid id, [FromBody] UpdatePolicySetRequest request, CancellationToken ct)
    {
        PolicySet? existing = await _store.GetPolicySetByIdAsync(id, ct);
        if (existing is null)
            return NotFound(ProblemDetailsFor(404, "Policy set not found."));

        if (request.Name is not null) existing.Name = request.Name;
        if (request.Description is not null) existing.Description = request.Description;
        if (request.CombiningAlgorithm is not null)
        {
            string[] validAlgorithms = ["DenyOverrides", "AllowOverrides", "FirstApplicable"];
            if (!validAlgorithms.Contains(request.CombiningAlgorithm))
                return BadRequest(ProblemDetailsFor(400,
                    $"Invalid combining algorithm. Must be one of: {string.Join(", ", validAlgorithms)}"));
            existing.CombiningAlgorithm = request.CombiningAlgorithm;
        }
        if (request.IsActive.HasValue) existing.IsActive = request.IsActive.Value;

        PolicySet updated = await _store.UpdatePolicySetAsync(existing, ct);
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        InvalidateEvaluatorCache(tenantId);

        await PublishPolicyEventAsync(EventType.PolicyUpdated, tenantId, updated.Id.ToString(), ct);

        return Ok(MapPolicySetToResponse(updated));
    }

    /// <summary>Deletes a policy set and all its rules.</summary>
    [HttpDelete("api/v1/admin/policies/{id:guid}")]
    public async Task<IActionResult> DeletePolicySet(Guid id, CancellationToken ct)
    {
        PolicySet? existing = await _store.GetPolicySetByIdAsync(id, ct);
        if (existing is null)
            return NotFound(ProblemDetailsFor(404, "Policy set not found."));

        await _store.DeletePolicySetAsync(id, ct);
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        InvalidateEvaluatorCache(tenantId);

        await PublishPolicyEventAsync(EventType.PolicyDeleted, tenantId, id.ToString(), ct);

        return NoContent();
    }

    // ── Policy Rule CRUD ──────────────────────────────────────────

    /// <summary>Adds a rule to a policy set.</summary>
    [HttpPost("api/v1/admin/policies/{id:guid}/rules")]
    public async Task<IActionResult> CreateRule(
        Guid id, [FromBody] CreatePolicyRuleRequest request, CancellationToken ct)
    {
        PolicySet? policySet = await _store.GetPolicySetByIdAsync(id, ct);
        if (policySet is null)
            return NotFound(ProblemDetailsFor(404, "Policy set not found."));

        if (string.IsNullOrWhiteSpace(request.Name))
            return BadRequest(ProblemDetailsFor(400, "Rule name is required."));

        if (!Enum.TryParse<PolicyEffect>(request.Effect, true, out PolicyEffect effect))
            return BadRequest(ProblemDetailsFor(400, "Invalid effect. Must be 'Allow' or 'Deny'."));

        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        var rule = new PolicyRule
        {
            TenantId = tenantId,
            Name = request.Name,
            Description = request.Description,
            Effect = effect,
            ConditionsJson = request.ConditionsJson ?? "[]",
            Priority = request.Priority ?? 100,
            IsActive = request.IsActive ?? true,
            PolicySetId = id
        };

        PolicyRule created = await _store.CreateRuleAsync(rule, ct);

        InvalidateEvaluatorCache(tenantId);

        await PublishPolicyEventAsync(EventType.PolicyCreated, tenantId, created.Id.ToString(), ct);

        return CreatedAtAction(
            nameof(GetPolicySet),
            new { id },
            MapRuleToResponse(created));
    }

    /// <summary>Updates a rule within a policy set.</summary>
    [HttpPut("api/v1/admin/policies/{id:guid}/rules/{ruleId:guid}")]
    public async Task<IActionResult> UpdateRule(
        Guid id, Guid ruleId, [FromBody] UpdatePolicyRuleRequest request, CancellationToken ct)
    {
        PolicyRule? existing = await _store.GetRuleByIdAsync(ruleId, ct);
        if (existing is null || existing.PolicySetId != id)
            return NotFound(ProblemDetailsFor(404, "Rule not found in the specified policy set."));

        if (request.Name is not null) existing.Name = request.Name;
        if (request.Description is not null) existing.Description = request.Description;
        if (request.Effect is not null)
        {
            if (!Enum.TryParse<PolicyEffect>(request.Effect, true, out PolicyEffect effect))
                return BadRequest(ProblemDetailsFor(400, "Invalid effect. Must be 'Allow' or 'Deny'."));
            existing.Effect = effect;
        }
        if (request.ConditionsJson is not null) existing.ConditionsJson = request.ConditionsJson;
        if (request.Priority.HasValue) existing.Priority = request.Priority.Value;
        if (request.IsActive.HasValue) existing.IsActive = request.IsActive.Value;

        PolicyRule updated = await _store.UpdateRuleAsync(existing, ct);
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        InvalidateEvaluatorCache(tenantId);

        await PublishPolicyEventAsync(EventType.PolicyUpdated, tenantId, updated.Id.ToString(), ct);

        return Ok(MapRuleToResponse(updated));
    }

    /// <summary>Deletes a rule from a policy set.</summary>
    [HttpDelete("api/v1/admin/policies/{id:guid}/rules/{ruleId:guid}")]
    public async Task<IActionResult> DeleteRule(Guid id, Guid ruleId, CancellationToken ct)
    {
        PolicyRule? existing = await _store.GetRuleByIdAsync(ruleId, ct);
        if (existing is null || existing.PolicySetId != id)
            return NotFound(ProblemDetailsFor(404, "Rule not found in the specified policy set."));

        await _store.DeleteRuleAsync(ruleId, ct);
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        InvalidateEvaluatorCache(tenantId);

        await PublishPolicyEventAsync(EventType.PolicyDeleted, tenantId, ruleId.ToString(), ct);

        return NoContent();
    }

    // ── Helpers ────────────────────────────────────────────────────

    /// <summary>
    /// Invalidates the evaluator's in-memory cache for the current tenant.
    /// </summary>
    private void InvalidateEvaluatorCache(Guid tenantId)
    {
        if (_evaluator is AbacPolicyEvaluator abac)
        {
            abac.InvalidateCache(tenantId);
        }
    }

    private async Task PublishPolicyEventAsync(EventType eventType, Guid tenantId, string targetId, CancellationToken ct)
    {
        try
        {
            await _eventPublisher.PublishAsync(new DomainEvent(
                Id: Guid.NewGuid(),
                EventType: eventType,
                TenantId: tenantId == Guid.Empty ? null : tenantId,
                ActorType: ActorType.Admin,
                ActorId: null,
                TargetType: "Policy",
                TargetId: targetId,
                Timestamp: DateTimeOffset.UtcNow,
                CorrelationId: null,
                Data: new Dictionary<string, object> { ["action"] = eventType.ToString() }
            ), ct);
        }
        catch
        {
            // Event publishing failure should not break admin operations.
        }
    }

    private static object MapPolicySetToResponse(PolicySet ps) => new
    {
        ps.Id,
        ps.TenantId,
        ps.Name,
        ps.Description,
        ps.CombiningAlgorithm,
        ps.IsActive,
        Rules = ps.Rules?.Select(MapRuleToResponse) ?? [],
        ps.CreatedAt,
        ps.UpdatedAt
    };

    private static object MapRuleToResponse(PolicyRule r) => new
    {
        r.Id,
        r.TenantId,
        r.Name,
        r.Description,
        Effect = r.Effect.ToString(),
        r.ConditionsJson,
        r.Priority,
        r.IsActive,
        r.PolicySetId,
        r.CreatedAt,
        r.UpdatedAt
    };

    private static object ProblemDetailsFor(int status, string detail) => new
    {
        type = $"https://httpstatuses.com/{status}",
        title = status switch
        {
            400 => "Bad Request",
            404 => "Not Found",
            409 => "Conflict",
            _ => "Error"
        },
        status,
        detail
    };
}

// ── Request DTOs ────────────────────────────────────────────────

/// <summary>Request DTO for creating a policy set.</summary>
public sealed record CreatePolicySetRequest
{
    /// <summary>Policy set name.</summary>
    public string Name { get; init; } = string.Empty;

    /// <summary>Optional description.</summary>
    public string? Description { get; init; }

    /// <summary>Combining algorithm (DenyOverrides, AllowOverrides, FirstApplicable). Defaults to DenyOverrides.</summary>
    public string? CombiningAlgorithm { get; init; }

    /// <summary>Whether this policy set is active. Defaults to true.</summary>
    public bool? IsActive { get; init; }
}

/// <summary>Request DTO for updating a policy set.</summary>
public sealed record UpdatePolicySetRequest
{
    /// <summary>Updated name.</summary>
    public string? Name { get; init; }

    /// <summary>Updated description.</summary>
    public string? Description { get; init; }

    /// <summary>Updated combining algorithm.</summary>
    public string? CombiningAlgorithm { get; init; }

    /// <summary>Updated active status.</summary>
    public bool? IsActive { get; init; }
}

/// <summary>Request DTO for creating a policy rule.</summary>
public sealed record CreatePolicyRuleRequest
{
    /// <summary>Rule name.</summary>
    public string Name { get; init; } = string.Empty;

    /// <summary>Optional description.</summary>
    public string? Description { get; init; }

    /// <summary>Effect: "Allow" or "Deny".</summary>
    public string Effect { get; init; } = string.Empty;

    /// <summary>JSON array of conditions. Defaults to "[]" (match all).</summary>
    public string? ConditionsJson { get; init; }

    /// <summary>Priority (lower = higher priority). Defaults to 100.</summary>
    public int? Priority { get; init; }

    /// <summary>Whether this rule is active. Defaults to true.</summary>
    public bool? IsActive { get; init; }
}

/// <summary>Request DTO for updating a policy rule.</summary>
public sealed record UpdatePolicyRuleRequest
{
    /// <summary>Updated name.</summary>
    public string? Name { get; init; }

    /// <summary>Updated description.</summary>
    public string? Description { get; init; }

    /// <summary>Updated effect.</summary>
    public string? Effect { get; init; }

    /// <summary>Updated conditions JSON.</summary>
    public string? ConditionsJson { get; init; }

    /// <summary>Updated priority.</summary>
    public int? Priority { get; init; }

    /// <summary>Updated active status.</summary>
    public bool? IsActive { get; init; }
}
