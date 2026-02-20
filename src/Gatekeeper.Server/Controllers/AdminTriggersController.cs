using Gatekeeper.Core.Interfaces;
using Microsoft.AspNetCore.Mvc;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Admin API for managing serverless trigger configurations.
/// Errors use RFC 7807 Problem Details format.
/// </summary>
[ApiController]
[Route("api/v1/admin/triggers")]
public sealed class AdminTriggersController : ControllerBase
{
    private readonly IEnumerable<IServerlessTrigger> _triggers;
    private readonly ITenantProvider _tenantProvider;
    private readonly ILogger<AdminTriggersController> _logger;

    // In-memory config store (production should persist to DB).
    private static readonly List<TriggerConfig> Configs = [];
    private static readonly object ConfigLock = new();

    /// <summary>
    /// Initializes a new instance of <see cref="AdminTriggersController"/>.
    /// </summary>
    public AdminTriggersController(
        IEnumerable<IServerlessTrigger> triggers,
        ITenantProvider tenantProvider,
        ILogger<AdminTriggersController> logger)
    {
        _triggers = triggers;
        _tenantProvider = tenantProvider;
        _logger = logger;
    }

    /// <summary>
    /// Lists all registered trigger types and their configurations.
    /// </summary>
    [HttpGet]
    public IActionResult ListTriggers()
    {
        var availableTypes = _triggers.Select(t => t.TriggerType).Distinct().OrderBy(t => t);

        List<TriggerConfig> configs;
        lock (ConfigLock)
        {
            Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
            configs = Configs.Where(c => c.TenantId == tenantId).ToList();
        }

        return Ok(new
        {
            available_trigger_types = availableTypes,
            configurations = configs.Select(c => new
            {
                id = c.Id,
                trigger_type = c.TriggerType,
                endpoint_url = c.EndpointUrl,
                event_types = c.EventTypes,
                enabled = c.Enabled
            })
        });
    }

    /// <summary>
    /// Creates a new trigger configuration.
    /// </summary>
    [HttpPost]
    public IActionResult CreateTrigger([FromBody] CreateTriggerRequest request)
    {
        if (string.IsNullOrWhiteSpace(request.TriggerType))
            return Problem(title: "Missing trigger_type", statusCode: 400);

        if (string.IsNullOrWhiteSpace(request.EndpointUrl))
            return Problem(title: "Missing endpoint_url", statusCode: 400);

        IServerlessTrigger? trigger = _triggers.FirstOrDefault(
            t => t.TriggerType.Equals(request.TriggerType, StringComparison.OrdinalIgnoreCase));

        if (trigger is null)
        {
            return Problem(
                title: "Unknown trigger type",
                detail: $"Trigger type '{request.TriggerType}' is not registered.",
                statusCode: 400);
        }

        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        var config = new TriggerConfig
        {
            Id = Guid.NewGuid(),
            TenantId = tenantId,
            TriggerType = request.TriggerType,
            EndpointUrl = request.EndpointUrl,
            EventTypes = request.EventTypes ?? [],
            Enabled = request.Enabled ?? true
        };

        lock (ConfigLock)
        {
            Configs.Add(config);
        }

        _logger.LogInformation(
            "Created trigger config {ConfigId} of type {TriggerType} for tenant {TenantId}",
            config.Id, config.TriggerType, tenantId);

        return Created($"/api/v1/admin/triggers/{config.Id}", new
        {
            id = config.Id,
            trigger_type = config.TriggerType,
            endpoint_url = config.EndpointUrl,
            event_types = config.EventTypes,
            enabled = config.Enabled
        });
    }

    /// <summary>
    /// Sends a test invocation to a configured trigger.
    /// </summary>
    [HttpPost("{id:guid}/test")]
    public async Task<IActionResult> TestTrigger(Guid id, CancellationToken ct)
    {
        TriggerConfig? config;
        lock (ConfigLock)
        {
            config = Configs.FirstOrDefault(c => c.Id == id);
        }

        if (config is null)
            return Problem(title: "Trigger configuration not found", statusCode: 404);

        IServerlessTrigger? trigger = _triggers.FirstOrDefault(
            t => t.TriggerType.Equals(config.TriggerType, StringComparison.OrdinalIgnoreCase));

        if (trigger is null)
            return Problem(title: "Trigger implementation not found", statusCode: 500);

        string testPayload = System.Text.Json.JsonSerializer.Serialize(new
        {
            event_type = "test",
            timestamp = DateTimeOffset.UtcNow,
            message = "Test invocation from Gatekeeper admin"
        });

        TriggerInvocationResult result = await trigger.InvokeAsync(
            config.EndpointUrl, testPayload, null, ct);

        return Ok(new
        {
            success = result.Success,
            status_code = result.StatusCode,
            response_body = result.ResponseBody,
            error_message = result.ErrorMessage
        });
    }
}

/// <summary>
/// Request body for creating a trigger configuration.
/// </summary>
public sealed class CreateTriggerRequest
{
    /// <summary>Trigger type (e.g., "Lambda", "AzureFunction", "Webhook").</summary>
    public string TriggerType { get; set; } = string.Empty;

    /// <summary>The endpoint URL to invoke.</summary>
    public string EndpointUrl { get; set; } = string.Empty;

    /// <summary>Event types that should fire this trigger.</summary>
    public List<string>? EventTypes { get; set; }

    /// <summary>Whether the trigger is enabled.</summary>
    public bool? Enabled { get; set; }
}

/// <summary>
/// Internal trigger configuration model.
/// </summary>
internal sealed class TriggerConfig
{
    public Guid Id { get; set; }
    public Guid TenantId { get; set; }
    public string TriggerType { get; set; } = string.Empty;
    public string EndpointUrl { get; set; } = string.Empty;
    public List<string> EventTypes { get; set; } = [];
    public bool Enabled { get; set; } = true;
}
