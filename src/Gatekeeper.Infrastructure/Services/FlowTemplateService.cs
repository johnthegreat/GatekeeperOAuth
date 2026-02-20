using System.Text.Json;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// Manages authentication flow templates including built-in templates,
/// import/export, and template instantiation.
/// </summary>
public sealed class FlowTemplateService : IFlowTemplateService
{
    private readonly GatekeeperDbContext _db;

    public FlowTemplateService(GatekeeperDbContext db)
    {
        _db = db;
    }

    public async Task<List<FlowTemplate>> ListTemplatesAsync(Guid tenantId, CancellationToken ct)
    {
        return await _db.Set<FlowTemplate>()
            .Where(t => t.IsBuiltIn || t.TenantId == tenantId)
            .OrderBy(t => t.Category)
            .ThenBy(t => t.Name)
            .ToListAsync(ct);
    }

    public async Task<FlowTemplate?> GetTemplateAsync(Guid templateId, CancellationToken ct)
    {
        return await _db.Set<FlowTemplate>()
            .FirstOrDefaultAsync(t => t.Id == templateId, ct);
    }

    public async Task<FlowTemplate> CreateFromFlowAsync(Guid flowId, Guid tenantId, string name, string? description, string? category, CancellationToken ct)
    {
        var flow = await _db.AuthFlows.FirstOrDefaultAsync(f => f.Id == flowId, ct)
            ?? throw new System.Collections.Generic.KeyNotFoundException($"Flow {flowId} not found");

        // Capture graph if exists
        string? graphJson = null;
        var nodes = await _db.FlowNodes.Where(n => n.FlowId == flowId).ToListAsync(ct);
        var edges = await _db.FlowEdges.Where(e => e.FlowId == flowId).ToListAsync(ct);
        if (nodes.Count > 0)
        {
            graphJson = JsonSerializer.Serialize(new
            {
                nodes = nodes.Select(n => new { n.Id, n.NodeType, n.Label, n.PositionX, n.PositionY, n.StepType, n.ConfigJson, n.ExpressionLanguage, n.Expression }),
                edges = edges.Select(e => new { e.Id, e.SourceNodeId, e.TargetNodeId, e.Label, e.Condition, e.IsDefault })
            });
        }

        var template = new FlowTemplate
        {
            Id = Guid.NewGuid(),
            TenantId = tenantId,
            Name = name,
            Description = description,
            Category = category,
            GraphJson = graphJson,
            StepsJson = flow.StepsJson,
            IsBuiltIn = false,
            CreatedAt = DateTimeOffset.UtcNow
        };

        _db.Set<FlowTemplate>().Add(template);
        await _db.SaveChangesAsync(ct);
        return template;
    }

    public async Task<FlowTemplate> CreateTemplateAsync(FlowTemplate template, CancellationToken ct)
    {
        template.Id = Guid.NewGuid();
        template.CreatedAt = DateTimeOffset.UtcNow;
        _db.Set<FlowTemplate>().Add(template);
        await _db.SaveChangesAsync(ct);
        return template;
    }

    public async Task<bool> DeleteTemplateAsync(Guid templateId, Guid tenantId, CancellationToken ct)
    {
        var template = await _db.Set<FlowTemplate>()
            .FirstOrDefaultAsync(t => t.Id == templateId && t.TenantId == tenantId && !t.IsBuiltIn, ct);
        if (template is null) return false;

        _db.Set<FlowTemplate>().Remove(template);
        await _db.SaveChangesAsync(ct);
        return true;
    }

    public async Task<AuthFlow> InstantiateTemplateAsync(Guid templateId, Guid tenantId, string flowName, CancellationToken ct)
    {
        var template = await _db.Set<FlowTemplate>()
            .FirstOrDefaultAsync(t => t.Id == templateId, ct)
            ?? throw new System.Collections.Generic.KeyNotFoundException($"Template {templateId} not found");

        var now = DateTimeOffset.UtcNow;
        var flow = new AuthFlow
        {
            Id = Guid.NewGuid(),
            TenantId = tenantId,
            Name = flowName,
            Description = $"Created from template: {template.Name}",
            StepsJson = template.StepsJson,
            IsDefault = false,
            IsActive = true,
            CreatedAt = now,
            UpdatedAt = now
        };

        _db.AuthFlows.Add(flow);
        await _db.SaveChangesAsync(ct);
        return flow;
    }

    public async Task<string> ExportFlowAsync(Guid flowId, CancellationToken ct)
    {
        var flow = await _db.AuthFlows.FirstOrDefaultAsync(f => f.Id == flowId, ct)
            ?? throw new System.Collections.Generic.KeyNotFoundException($"Flow {flowId} not found");

        // Capture graph
        string? graphJson = null;
        var nodes = await _db.FlowNodes.Where(n => n.FlowId == flowId).ToListAsync(ct);
        var edges = await _db.FlowEdges.Where(e => e.FlowId == flowId).ToListAsync(ct);
        if (nodes.Count > 0)
        {
            graphJson = JsonSerializer.Serialize(new
            {
                nodes = nodes.Select(n => new { n.Id, n.NodeType, n.Label, n.PositionX, n.PositionY, n.StepType, n.ConfigJson, n.ExpressionLanguage, n.Expression }),
                edges = edges.Select(e => new { e.Id, e.SourceNodeId, e.TargetNodeId, e.Label, e.Condition, e.IsDefault })
            });
        }

        var export = new
        {
            version = "1.0",
            name = flow.Name,
            description = flow.Description,
            stepsJson = flow.StepsJson,
            graphJson,
            exportedAt = DateTimeOffset.UtcNow
        };

        return JsonSerializer.Serialize(export, new JsonSerializerOptions { WriteIndented = true });
    }

    public async Task<AuthFlow> ImportFlowAsync(Guid tenantId, string exportJson, CancellationToken ct)
    {
        using var doc = JsonDocument.Parse(exportJson);
        var root = doc.RootElement;

        var name = root.GetProperty("name").GetString() ?? "Imported Flow";
        var description = root.TryGetProperty("description", out var descProp) ? descProp.GetString() : null;
        var stepsJson = root.TryGetProperty("stepsJson", out var stepsProp) ? stepsProp.GetString() ?? "[]" : "[]";

        var now = DateTimeOffset.UtcNow;
        var flow = new AuthFlow
        {
            Id = Guid.NewGuid(),
            TenantId = tenantId,
            Name = name,
            Description = description,
            StepsJson = stepsJson,
            IsDefault = false,
            IsActive = true,
            CreatedAt = now,
            UpdatedAt = now
        };

        _db.AuthFlows.Add(flow);
        await _db.SaveChangesAsync(ct);
        return flow;
    }

    /// <summary>Seeds built-in templates if not already present.</summary>
    public async Task SeedBuiltInTemplatesAsync(CancellationToken ct)
    {
        var existingCount = await _db.Set<FlowTemplate>().CountAsync(t => t.IsBuiltIn, ct);
        if (existingCount > 0) return;

        var builtIns = new[]
        {
            new FlowTemplate
            {
                Id = Guid.NewGuid(),
                Name = "Simple Password",
                Description = "Basic username/password authentication with no additional factors.",
                Category = "Authentication",
                StepsJson = JsonSerializer.Serialize(new[] { new { step_type = "PasswordVerify", order = 1, condition = (string?)null, config = (Dictionary<string, string>?)null } }),
                IsBuiltIn = true,
                CreatedAt = DateTimeOffset.UtcNow
            },
            new FlowTemplate
            {
                Id = Guid.NewGuid(),
                Name = "MFA Required",
                Description = "Password authentication followed by a mandatory MFA challenge.",
                Category = "Authentication",
                StepsJson = JsonSerializer.Serialize(new object[] {
                    new { step_type = "PasswordVerify", order = 1, condition = (string?)null, config = (Dictionary<string, string>?)null },
                    new { step_type = "MfaChallenge", order = 2, condition = (string?)null, config = (Dictionary<string, string>?)null }
                }),
                IsBuiltIn = true,
                CreatedAt = DateTimeOffset.UtcNow
            },
            new FlowTemplate
            {
                Id = Guid.NewGuid(),
                Name = "Adaptive Risk",
                Description = "Password authentication with risk-based MFA — only challenges when risk score is elevated.",
                Category = "Security",
                StepsJson = JsonSerializer.Serialize(new object[] {
                    new { step_type = "PasswordVerify", order = 1, condition = (string?)null, config = (Dictionary<string, string>?)null },
                    new { step_type = "RiskAssessment", order = 2, condition = (string?)null, config = (Dictionary<string, string>?)null },
                    new { step_type = "MfaChallenge", order = 3, condition = "risk_score >= 50", config = (Dictionary<string, string>?)null }
                }),
                IsBuiltIn = true,
                CreatedAt = DateTimeOffset.UtcNow
            },
            new FlowTemplate
            {
                Id = Guid.NewGuid(),
                Name = "External IdP",
                Description = "Redirect to an external identity provider for authentication.",
                Category = "Federation",
                StepsJson = JsonSerializer.Serialize(new[] { new { step_type = "ExternalIdpRedirect", order = 1, condition = (string?)null, config = (Dictionary<string, string>?)null } }),
                IsBuiltIn = true,
                CreatedAt = DateTimeOffset.UtcNow
            }
        };

        _db.Set<FlowTemplate>().AddRange(builtIns);
        await _db.SaveChangesAsync(ct);
    }
}
