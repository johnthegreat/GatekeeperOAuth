using Gatekeeper.Core.Interfaces;
using Microsoft.AspNetCore.Mvc;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Admin endpoints for managing protocol adapters per tenant.
/// </summary>
[ApiController]
[Route("api/v1/admin/protocols")]
public sealed class AdminProtocolsController : ControllerBase
{
    private readonly IProtocolAdapterRegistry _registry;
    private readonly ITenantProvider _tenantProvider;
    private readonly ILogger<AdminProtocolsController> _logger;

    public AdminProtocolsController(
        IProtocolAdapterRegistry registry,
        ITenantProvider tenantProvider,
        ILogger<AdminProtocolsController> logger)
    {
        _registry = registry;
        _tenantProvider = tenantProvider;
        _logger = logger;
    }

    /// <summary>
    /// Lists all available protocols and their enabled status for the current tenant.
    /// </summary>
    [HttpGet]
    public async Task<IActionResult> ListProtocols(CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        var protocols = new List<object>();
        foreach (IProtocolAdapter adapter in _registry.GetAll())
        {
            bool enabled = await adapter.IsEnabledAsync(tenantId, ct);
            ProtocolMetadata metadata = await adapter.GetMetadataAsync(tenantId, ct);

            protocols.Add(new
            {
                protocolName = adapter.ProtocolName,
                displayName = adapter.DisplayName,
                enabled,
                endpoints = metadata.Endpoints,
                supportedFeatures = metadata.SupportedFeatures
            });
        }

        return Ok(new { protocols });
    }

    /// <summary>
    /// Enables a protocol with optional configuration.
    /// </summary>
    [HttpPost]
    public async Task<IActionResult> EnableProtocol([FromBody] EnableProtocolRequest request, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(request.ProtocolName))
        {
            return Problem(
                title: "Missing protocol name",
                detail: "The protocolName field is required.",
                statusCode: StatusCodes.Status400BadRequest);
        }

        IProtocolAdapter? adapter = _registry.Get(request.ProtocolName);
        if (adapter is null)
        {
            return Problem(
                title: "Unknown protocol",
                detail: $"Protocol '{request.ProtocolName}' is not registered.",
                statusCode: StatusCodes.Status404NotFound);
        }

        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        await _registry.EnableProtocolAsync(tenantId, request.ProtocolName, request.Configuration, ct);

        return Ok(new { message = $"Protocol '{request.ProtocolName}' enabled", protocolName = request.ProtocolName });
    }

    /// <summary>
    /// Updates configuration for an enabled protocol.
    /// </summary>
    [HttpPut("{protocolName}")]
    public async Task<IActionResult> UpdateProtocolConfig(string protocolName, [FromBody] UpdateProtocolConfigRequest request, CancellationToken ct)
    {
        IProtocolAdapter? adapter = _registry.Get(protocolName);
        if (adapter is null)
        {
            return Problem(
                title: "Unknown protocol",
                detail: $"Protocol '{protocolName}' is not registered.",
                statusCode: StatusCodes.Status404NotFound);
        }

        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        await _registry.UpdateProtocolConfigAsync(tenantId, protocolName, request.Configuration, ct);

        return Ok(new { message = $"Protocol '{protocolName}' configuration updated", protocolName });
    }

    /// <summary>
    /// Disables a protocol for the current tenant.
    /// </summary>
    [HttpDelete("{protocolName}")]
    public async Task<IActionResult> DisableProtocol(string protocolName, CancellationToken ct)
    {
        IProtocolAdapter? adapter = _registry.Get(protocolName);
        if (adapter is null)
        {
            return Problem(
                title: "Unknown protocol",
                detail: $"Protocol '{protocolName}' is not registered.",
                statusCode: StatusCodes.Status404NotFound);
        }

        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        await _registry.DisableProtocolAsync(tenantId, protocolName, ct);

        return Ok(new { message = $"Protocol '{protocolName}' disabled", protocolName });
    }
}

/// <summary>DTO for enabling a protocol.</summary>
public sealed record EnableProtocolRequest(string ProtocolName, IDictionary<string, object>? Configuration);

/// <summary>DTO for updating protocol configuration.</summary>
public sealed record UpdateProtocolConfigRequest(IDictionary<string, object> Configuration);
