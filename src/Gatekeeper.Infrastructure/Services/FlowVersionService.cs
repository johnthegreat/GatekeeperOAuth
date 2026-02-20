using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// Manages version history for authentication flows.
/// </summary>
public sealed class FlowVersionService : IFlowVersionService
{
    private readonly GatekeeperDbContext _db;

    public FlowVersionService(GatekeeperDbContext db)
    {
        _db = db;
    }

    public async Task<FlowVersion> CreateVersionAsync(Guid flowId, string? createdBy, string? changeDescription, CancellationToken ct)
    {
        var flow = await _db.AuthFlows.FirstOrDefaultAsync(f => f.Id == flowId, ct)
            ?? throw new System.Collections.Generic.KeyNotFoundException($"Flow {flowId} not found");

        // Get current max version number
        var maxVersion = await _db.Set<FlowVersion>()
            .Where(v => v.FlowId == flowId)
            .MaxAsync(v => (int?)v.VersionNumber, ct) ?? 0;

        // Capture graph snapshot if nodes exist
        string? graphSnapshot = null;
        var nodes = await _db.FlowNodes.Where(n => n.FlowId == flowId).ToListAsync(ct);
        var edges = await _db.FlowEdges.Where(e => e.FlowId == flowId).ToListAsync(ct);
        if (nodes.Count > 0)
        {
            graphSnapshot = System.Text.Json.JsonSerializer.Serialize(new
            {
                nodes = nodes.Select(n => new { n.Id, n.NodeType, n.Label, n.PositionX, n.PositionY, n.StepType, n.ConfigJson, n.ExpressionLanguage, n.Expression }),
                edges = edges.Select(e => new { e.Id, e.SourceNodeId, e.TargetNodeId, e.Label, e.Condition, e.IsDefault })
            });
        }

        var version = new FlowVersion
        {
            Id = Guid.NewGuid(),
            FlowId = flowId,
            VersionNumber = maxVersion + 1,
            StepsJsonSnapshot = flow.StepsJson,
            GraphSnapshot = graphSnapshot,
            CreatedAt = DateTimeOffset.UtcNow,
            CreatedBy = createdBy,
            ChangeDescription = changeDescription
        };

        _db.Set<FlowVersion>().Add(version);
        await _db.SaveChangesAsync(ct);
        return version;
    }

    public async Task<List<FlowVersionDto>> ListVersionsAsync(Guid flowId, CancellationToken ct)
    {
        return await _db.Set<FlowVersion>()
            .Where(v => v.FlowId == flowId)
            .OrderByDescending(v => v.VersionNumber)
            .Select(v => new FlowVersionDto(v.Id, v.FlowId, v.VersionNumber, v.CreatedAt, v.CreatedBy, v.ChangeDescription))
            .ToListAsync(ct);
    }

    public async Task<FlowVersionDetailDto?> GetVersionAsync(Guid flowId, Guid versionId, CancellationToken ct)
    {
        var v = await _db.Set<FlowVersion>()
            .FirstOrDefaultAsync(x => x.FlowId == flowId && x.Id == versionId, ct);
        if (v is null) return null;

        return new FlowVersionDetailDto(v.Id, v.FlowId, v.VersionNumber, v.StepsJsonSnapshot, v.GraphSnapshot, v.CreatedAt, v.CreatedBy, v.ChangeDescription);
    }

    public async Task<FlowVersion> RollbackToVersionAsync(Guid flowId, Guid versionId, string? rolledBackBy, CancellationToken ct)
    {
        var targetVersion = await _db.Set<FlowVersion>()
            .FirstOrDefaultAsync(v => v.FlowId == flowId && v.Id == versionId, ct)
            ?? throw new System.Collections.Generic.KeyNotFoundException($"Version {versionId} not found for flow {flowId}");

        var flow = await _db.AuthFlows.FirstOrDefaultAsync(f => f.Id == flowId, ct)
            ?? throw new System.Collections.Generic.KeyNotFoundException($"Flow {flowId} not found");

        // Restore the flow's steps from the target version
        flow.StepsJson = targetVersion.StepsJsonSnapshot;
        flow.UpdatedAt = DateTimeOffset.UtcNow;

        // Create a new version recording the rollback
        var newVersion = await CreateVersionAsync(flowId, rolledBackBy, $"Rolled back to version {targetVersion.VersionNumber}", ct);

        return newVersion;
    }

    public async Task<FlowVersionDiffDto?> DiffVersionsAsync(Guid flowId, int fromVersion, int toVersion, CancellationToken ct)
    {
        var from = await _db.Set<FlowVersion>()
            .FirstOrDefaultAsync(v => v.FlowId == flowId && v.VersionNumber == fromVersion, ct);
        var to = await _db.Set<FlowVersion>()
            .FirstOrDefaultAsync(v => v.FlowId == flowId && v.VersionNumber == toVersion, ct);

        if (from is null || to is null) return null;

        return new FlowVersionDiffDto(
            fromVersion,
            toVersion,
            from.StepsJsonSnapshot != to.StepsJsonSnapshot,
            from.GraphSnapshot != to.GraphSnapshot,
            from.StepsJsonSnapshot,
            to.StepsJsonSnapshot);
    }
}
