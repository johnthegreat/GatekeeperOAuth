using Gatekeeper.Core.Models;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Manages authentication flow templates.
/// </summary>
public interface IFlowTemplateService
{
    /// <summary>Lists all templates available to the tenant (built-in + tenant-specific).</summary>
    Task<List<FlowTemplate>> ListTemplatesAsync(Guid tenantId, CancellationToken ct);

    /// <summary>Gets a template by ID.</summary>
    Task<FlowTemplate?> GetTemplateAsync(Guid templateId, CancellationToken ct);

    /// <summary>Creates a new template from an existing flow.</summary>
    Task<FlowTemplate> CreateFromFlowAsync(Guid flowId, Guid tenantId, string name, string? description, string? category, CancellationToken ct);

    /// <summary>Creates a new custom template directly.</summary>
    Task<FlowTemplate> CreateTemplateAsync(FlowTemplate template, CancellationToken ct);

    /// <summary>Deletes a tenant-specific template (cannot delete built-in).</summary>
    Task<bool> DeleteTemplateAsync(Guid templateId, Guid tenantId, CancellationToken ct);

    /// <summary>
    /// Instantiates a template into a new AuthFlow for the given tenant.
    /// Returns the created flow.
    /// </summary>
    Task<AuthFlow> InstantiateTemplateAsync(Guid templateId, Guid tenantId, string flowName, CancellationToken ct);

    /// <summary>Exports a flow as a portable JSON object.</summary>
    Task<string> ExportFlowAsync(Guid flowId, CancellationToken ct);

    /// <summary>Imports a flow from a portable JSON object.</summary>
    Task<AuthFlow> ImportFlowAsync(Guid tenantId, string exportJson, CancellationToken ct);
}
