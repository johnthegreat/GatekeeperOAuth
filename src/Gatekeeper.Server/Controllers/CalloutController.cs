using System.Text.Json;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;
using Microsoft.AspNetCore.Mvc;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Admin API for managing external callout definitions and evaluating rules.
/// Errors use RFC 7807 Problem Details format.
/// </summary>
[ApiController]
public sealed class CalloutController : ControllerBase
{
    private readonly IExternalCalloutService _calloutService;
    private readonly IRulesEngine _rulesEngine;
    private readonly ITenantProvider _tenantProvider;
    private readonly ILogger<CalloutController> _logger;

    /// <summary>Valid trigger point values.</summary>
    private static readonly string[] ValidTriggerPoints =
        ["PreToken", "PostLogin", "PreRegistration", "PostRegistration"];

    /// <summary>
    /// Initializes a new instance of <see cref="CalloutController"/>.
    /// </summary>
    public CalloutController(
        IExternalCalloutService calloutService,
        IRulesEngine rulesEngine,
        ITenantProvider tenantProvider,
        ILogger<CalloutController> logger)
    {
        _calloutService = calloutService;
        _rulesEngine = rulesEngine;
        _tenantProvider = tenantProvider;
        _logger = logger;
    }

    // ── Callout CRUD ──────────────────────────────────────────────

    /// <summary>Lists all external callout definitions for the current tenant.</summary>
    [HttpGet("api/v1/admin/callouts")]
    public async Task<IActionResult> List(CancellationToken ct)
    {
        Guid? tenantId = _tenantProvider.GetCurrentTenantId();
        List<ExternalCalloutDefinition> callouts = await _calloutService.ListAsync(tenantId, ct);

        return Ok(callouts.Select(MapToResponse));
    }

    /// <summary>Creates a new external callout definition.</summary>
    [HttpPost("api/v1/admin/callouts")]
    public async Task<IActionResult> Create(
        [FromBody] CreateCalloutRequest request,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(request.Name))
            return BadRequest(ProblemDetailsFor(400, "Name is required."));

        if (string.IsNullOrWhiteSpace(request.Url))
            return BadRequest(ProblemDetailsFor(400, "URL is required."));

        if (!Uri.TryCreate(request.Url, UriKind.Absolute, out Uri? uri) ||
            (uri.Scheme != "https" && uri.Scheme != "http"))
        {
            return BadRequest(ProblemDetailsFor(400, "URL must be a valid absolute HTTP or HTTPS URL."));
        }

        if (string.IsNullOrWhiteSpace(request.TriggerPoint) ||
            !ValidTriggerPoints.Contains(request.TriggerPoint))
        {
            return BadRequest(ProblemDetailsFor(400,
                $"TriggerPoint must be one of: {string.Join(", ", ValidTriggerPoints)}"));
        }

        // Validate custom headers JSON if provided
        string? customHeadersJson = null;
        if (request.CustomHeaders is not null)
        {
            try
            {
                customHeadersJson = JsonSerializer.Serialize(request.CustomHeaders);
            }
            catch (JsonException)
            {
                return BadRequest(ProblemDetailsFor(400, "CustomHeaders must be a valid dictionary."));
            }
        }

        Guid? tenantId = _tenantProvider.GetCurrentTenantId();

        var definition = new ExternalCalloutDefinition
        {
            TenantId = tenantId,
            Name = request.Name.Trim(),
            Url = request.Url.Trim(),
            TriggerPoint = request.TriggerPoint,
            TimeoutMs = Math.Clamp(request.TimeoutMs ?? 5000, 100, 30000),
            MaxRetries = Math.Clamp(request.MaxRetries ?? 1, 0, 5),
            IsAsync = request.IsAsync ?? false,
            IsActive = request.IsActive ?? true,
            CustomHeadersJson = customHeadersJson
        };

        ExternalCalloutDefinition created = await _calloutService.CreateAsync(definition, ct);

        _logger.LogInformation(
            "Created external callout {CalloutId} ({CalloutName}) for trigger point {TriggerPoint}",
            created.Id, created.Name, created.TriggerPoint);

        return Created($"/api/v1/admin/callouts/{created.Id}", MapToResponse(created));
    }

    /// <summary>Deletes an external callout definition.</summary>
    [HttpDelete("api/v1/admin/callouts/{id:guid}")]
    public async Task<IActionResult> Delete(Guid id, CancellationToken ct)
    {
        Guid? tenantId = _tenantProvider.GetCurrentTenantId();
        List<ExternalCalloutDefinition> callouts = await _calloutService.ListAsync(tenantId, ct);
        ExternalCalloutDefinition? callout = callouts.FirstOrDefault(c => c.Id == id);

        if (callout is null)
            return NotFound(ProblemDetailsFor(404, "Callout definition not found."));

        await _calloutService.DeleteAsync(id, ct);

        _logger.LogInformation("Deleted external callout {CalloutId} ({CalloutName})",
            callout.Id, callout.Name);

        return NoContent();
    }

    // ── Rules Engine ──────────────────────────────────────────────

    /// <summary>
    /// Evaluates a JSON rule definition against the provided context.
    /// Useful for testing rules before deploying them.
    /// </summary>
    [HttpPost("api/v1/admin/rules/evaluate")]
    public async Task<IActionResult> EvaluateRule(
        [FromBody] EvaluateRuleRequest request,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(request.RuleDefinitionJson))
            return BadRequest(ProblemDetailsFor(400, "RuleDefinitionJson is required."));

        if (request.Context is null || request.Context.Count == 0)
            return BadRequest(ProblemDetailsFor(400, "Context dictionary is required and must not be empty."));

        // Convert JsonElement values to proper types for the rules engine
        IDictionary<string, object> context = ConvertContext(request.Context);

        RuleEvaluationResult result = await _rulesEngine.EvaluateAsync(
            request.RuleDefinitionJson, context, ct);

        return Ok(result);
    }

    // ── Helpers ────────────────────────────────────────────────────

    private static object MapToResponse(ExternalCalloutDefinition c) => new
    {
        c.Id,
        c.TenantId,
        c.Name,
        c.Url,
        c.TriggerPoint,
        c.TimeoutMs,
        c.MaxRetries,
        c.IsAsync,
        c.IsActive,
        c.CreatedAt,
        CustomHeaders = DeserializeHeaders(c.CustomHeadersJson)
    };

    private static Dictionary<string, string>? DeserializeHeaders(string? json)
    {
        if (string.IsNullOrWhiteSpace(json)) return null;
        try
        {
            return JsonSerializer.Deserialize<Dictionary<string, string>>(json);
        }
        catch
        {
            return null;
        }
    }

    /// <summary>
    /// Converts a dictionary with potential JsonElement values to native types
    /// so the rules engine can evaluate conditions correctly.
    /// </summary>
    private static IDictionary<string, object> ConvertContext(Dictionary<string, object> raw)
    {
        Dictionary<string, object> converted = new(raw.Count);
        foreach (KeyValuePair<string, object> kvp in raw)
        {
            if (kvp.Value is JsonElement jsonElement)
            {
                converted[kvp.Key] = jsonElement.ValueKind switch
                {
                    JsonValueKind.String => jsonElement.GetString() ?? string.Empty,
                    JsonValueKind.Number when jsonElement.TryGetInt64(out long l) => l,
                    JsonValueKind.Number when jsonElement.TryGetDouble(out double d) => d,
                    JsonValueKind.True => true,
                    JsonValueKind.False => false,
                    _ => jsonElement.GetRawText()
                };
            }
            else
            {
                converted[kvp.Key] = kvp.Value;
            }
        }
        return converted;
    }

    private static object ProblemDetailsFor(int status, string detail) => new
    {
        type = $"https://httpstatuses.com/{status}",
        title = status switch
        {
            400 => "Bad Request",
            404 => "Not Found",
            _ => "Error"
        },
        status,
        detail
    };
}

// ── Request DTOs ────────────────────────────────────────────────

/// <summary>Request DTO for creating an external callout definition.</summary>
public sealed record CreateCalloutRequest
{
    /// <summary>Human-readable name for this callout.</summary>
    public string Name { get; init; } = string.Empty;

    /// <summary>URL to send callout payloads to.</summary>
    public string Url { get; init; } = string.Empty;

    /// <summary>Trigger point: PreToken, PostLogin, PreRegistration, PostRegistration.</summary>
    public string TriggerPoint { get; init; } = string.Empty;

    /// <summary>HTTP timeout in milliseconds (default 5000, max 30000).</summary>
    public int? TimeoutMs { get; init; }

    /// <summary>Maximum retry attempts on failure (default 1, max 5).</summary>
    public int? MaxRetries { get; init; }

    /// <summary>Whether the callout is fire-and-forget (default false).</summary>
    public bool? IsAsync { get; init; }

    /// <summary>Whether this callout is active (default true).</summary>
    public bool? IsActive { get; init; }

    /// <summary>Optional custom HTTP headers to include in the callout request.</summary>
    public Dictionary<string, string>? CustomHeaders { get; init; }
}

/// <summary>Request DTO for evaluating a JSON rule.</summary>
public sealed record EvaluateRuleRequest
{
    /// <summary>
    /// JSON string defining the rule. Format:
    /// {"name":"rule1","conditions":[{"field":"...","operator":"...","value":"..."}],"action":"allow|deny|stepUp"}
    /// </summary>
    public string RuleDefinitionJson { get; init; } = string.Empty;

    /// <summary>Key-value pairs representing the evaluation context.</summary>
    public Dictionary<string, object> Context { get; init; } = new();
}
