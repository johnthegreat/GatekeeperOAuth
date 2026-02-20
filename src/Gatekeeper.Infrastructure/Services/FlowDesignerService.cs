using System.Text.Json;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// Manages visual flow graphs — CRUD, structural validation, and
/// compilation of a node-edge DAG into the flat step list consumed
/// by <see cref="IAuthFlowOrchestrator"/>.
/// </summary>
public sealed class FlowDesignerService : IFlowDesignerService
{
    private readonly GatekeeperDbContext _db;

    public FlowDesignerService(GatekeeperDbContext db)
    {
        _db = db;
    }

    public async Task<FlowGraphDto?> GetGraphAsync(Guid flowId, CancellationToken ct)
    {
        var flow = await _db.AuthFlows.FirstOrDefaultAsync(f => f.Id == flowId, ct);
        if (flow is null) return null;

        var nodes = await _db.FlowNodes
            .Where(n => n.FlowId == flowId)
            .OrderBy(n => n.PositionY).ThenBy(n => n.PositionX)
            .ToListAsync(ct);

        var edges = await _db.FlowEdges
            .Where(e => e.FlowId == flowId)
            .ToListAsync(ct);

        return new FlowGraphDto(
            flowId,
            nodes.Select(MapNodeDto).ToList(),
            edges.Select(MapEdgeDto).ToList());
    }

    public async Task<FlowGraphDto> SaveGraphAsync(Guid flowId, SaveFlowGraphRequest request, CancellationToken ct)
    {
        var flow = await _db.AuthFlows.FirstOrDefaultAsync(f => f.Id == flowId, ct)
            ?? throw new System.Collections.Generic.KeyNotFoundException($"Flow {flowId} not found");

        // Remove existing graph
        var existingNodes = await _db.FlowNodes.Where(n => n.FlowId == flowId).ToListAsync(ct);
        var existingEdges = await _db.FlowEdges.Where(e => e.FlowId == flowId).ToListAsync(ct);
        _db.FlowEdges.RemoveRange(existingEdges);
        _db.FlowNodes.RemoveRange(existingNodes);
        await _db.SaveChangesAsync(ct);

        // Build ID map: client-provided ID → server ID
        var nodeIdMap = new Dictionary<Guid, Guid>();

        // Create new nodes
        var newNodes = new List<FlowNode>();
        foreach (var nr in request.Nodes)
        {
            var nodeId = nr.Id ?? Guid.NewGuid();
            nodeIdMap[nodeId] = nodeId;

            var node = new FlowNode
            {
                Id = nodeId,
                FlowId = flowId,
                NodeType = Enum.TryParse<FlowNodeType>(nr.NodeType, true, out var nt) ? nt : FlowNodeType.Step,
                Label = nr.Label,
                PositionX = nr.PositionX,
                PositionY = nr.PositionY,
                StepType = nr.StepType,
                ConfigJson = nr.ConfigJson,
                ExpressionLanguage = Enum.TryParse<ExpressionLanguage>(nr.ExpressionLanguage, true, out var el) ? el : null,
                Expression = nr.Expression
            };
            newNodes.Add(node);
        }
        _db.FlowNodes.AddRange(newNodes);

        // Create new edges
        var newEdges = new List<FlowEdge>();
        foreach (var er in request.Edges)
        {
            var edge = new FlowEdge
            {
                Id = er.Id ?? Guid.NewGuid(),
                FlowId = flowId,
                SourceNodeId = er.SourceNodeId,
                TargetNodeId = er.TargetNodeId,
                Label = er.Label,
                Condition = er.Condition,
                IsDefault = er.IsDefault
            };
            newEdges.Add(edge);
        }
        _db.FlowEdges.AddRange(newEdges);

        flow.UpdatedAt = DateTimeOffset.UtcNow;
        await _db.SaveChangesAsync(ct);

        return new FlowGraphDto(
            flowId,
            newNodes.Select(MapNodeDto).ToList(),
            newEdges.Select(MapEdgeDto).ToList());
    }

    public async Task<FlowGraphValidationResult> ValidateGraphAsync(Guid flowId, CancellationToken ct)
    {
        var errors = new List<string>();
        var warnings = new List<string>();

        var nodes = await _db.FlowNodes.Where(n => n.FlowId == flowId).ToListAsync(ct);
        var edges = await _db.FlowEdges.Where(e => e.FlowId == flowId).ToListAsync(ct);

        if (nodes.Count == 0)
        {
            errors.Add("Graph has no nodes.");
            return new FlowGraphValidationResult(false, errors, warnings);
        }

        // Check for exactly one Start node
        var startNodes = nodes.Where(n => n.NodeType == FlowNodeType.Start).ToList();
        if (startNodes.Count == 0)
            errors.Add("Graph must have exactly one Start node.");
        else if (startNodes.Count > 1)
            errors.Add($"Graph has {startNodes.Count} Start nodes; exactly one is required.");

        // Check for at least one End node
        var endNodes = nodes.Where(n => n.NodeType == FlowNodeType.End).ToList();
        if (endNodes.Count == 0)
            errors.Add("Graph must have at least one End node.");

        // Build adjacency list
        var nodeIds = nodes.Select(n => n.Id).ToHashSet();
        var adjacency = new Dictionary<Guid, List<Guid>>();
        foreach (var n in nodes)
            adjacency[n.Id] = [];

        foreach (var e in edges)
        {
            if (!nodeIds.Contains(e.SourceNodeId))
            {
                errors.Add($"Edge references non-existent source node {e.SourceNodeId}.");
                continue;
            }
            if (!nodeIds.Contains(e.TargetNodeId))
            {
                errors.Add($"Edge references non-existent target node {e.TargetNodeId}.");
                continue;
            }
            adjacency[e.SourceNodeId].Add(e.TargetNodeId);
        }

        // Check all nodes reachable from Start
        if (startNodes.Count == 1)
        {
            var reachable = new HashSet<Guid>();
            var queue = new Queue<Guid>();
            queue.Enqueue(startNodes[0].Id);
            reachable.Add(startNodes[0].Id);

            while (queue.Count > 0)
            {
                var current = queue.Dequeue();
                foreach (var neighbor in adjacency[current])
                {
                    if (reachable.Add(neighbor))
                        queue.Enqueue(neighbor);
                }
            }

            var unreachable = nodeIds.Except(reachable).ToList();
            if (unreachable.Count > 0)
            {
                var labels = nodes.Where(n => unreachable.Contains(n.Id)).Select(n => n.Label);
                errors.Add($"Unreachable nodes: {string.Join(", ", labels)}.");
            }
        }

        // Detect cycles via DFS (always run, even if other errors exist)
        {
            var visited = new HashSet<Guid>();
            var onStack = new HashSet<Guid>();
            bool hasCycle = false;

            void Dfs(Guid nodeId)
            {
                if (hasCycle) return;
                visited.Add(nodeId);
                onStack.Add(nodeId);
                foreach (var neighbor in adjacency[nodeId])
                {
                    if (onStack.Contains(neighbor))
                    {
                        hasCycle = true;
                        return;
                    }
                    if (!visited.Contains(neighbor))
                        Dfs(neighbor);
                }
                onStack.Remove(nodeId);
            }

            foreach (var nodeId in nodeIds)
            {
                if (!visited.Contains(nodeId))
                    Dfs(nodeId);
                if (hasCycle) break;
            }

            if (hasCycle)
                errors.Add("Graph contains a cycle. Auth flows must be acyclic (DAG).");
        }

        // Warnings for condition nodes without outgoing edges
        foreach (var node in nodes.Where(n => n.NodeType == FlowNodeType.Condition))
        {
            var outgoing = edges.Where(e => e.SourceNodeId == node.Id).ToList();
            if (outgoing.Count < 2)
                warnings.Add($"Condition node '{node.Label}' has fewer than 2 outgoing edges.");
            if (!outgoing.Any(e => e.IsDefault))
                warnings.Add($"Condition node '{node.Label}' has no default (fallback) edge.");
        }

        // Step nodes should have a StepType
        foreach (var node in nodes.Where(n => n.NodeType == FlowNodeType.Step))
        {
            if (string.IsNullOrWhiteSpace(node.StepType))
                warnings.Add($"Step node '{node.Label}' has no step type assigned.");
        }

        return new FlowGraphValidationResult(errors.Count == 0, errors, warnings);
    }

    public async Task<List<AuthFlowStepDefinition>> CompileGraphAsync(Guid flowId, CancellationToken ct)
    {
        var flow = await _db.AuthFlows.FirstOrDefaultAsync(f => f.Id == flowId, ct)
            ?? throw new System.Collections.Generic.KeyNotFoundException($"Flow {flowId} not found");

        var nodes = await _db.FlowNodes.Where(n => n.FlowId == flowId).ToListAsync(ct);
        var edges = await _db.FlowEdges.Where(e => e.FlowId == flowId).ToListAsync(ct);

        if (nodes.Count == 0)
        {
            flow.StepsJson = "[]";
            flow.UpdatedAt = DateTimeOffset.UtcNow;
            await _db.SaveChangesAsync(ct);
            return [];
        }

        // Topological sort using Kahn's algorithm
        var inDegree = nodes.ToDictionary(n => n.Id, _ => 0);
        var adjacency = new Dictionary<Guid, List<Guid>>();
        foreach (var n in nodes)
            adjacency[n.Id] = [];
        foreach (var e in edges)
        {
            adjacency[e.SourceNodeId].Add(e.TargetNodeId);
            inDegree[e.TargetNodeId]++;
        }

        var queue = new Queue<Guid>(inDegree.Where(kv => kv.Value == 0).Select(kv => kv.Key));
        var sorted = new List<FlowNode>();
        while (queue.Count > 0)
        {
            var nodeId = queue.Dequeue();
            var node = nodes.First(n => n.Id == nodeId);
            sorted.Add(node);
            foreach (var neighbor in adjacency[nodeId])
            {
                inDegree[neighbor]--;
                if (inDegree[neighbor] == 0)
                    queue.Enqueue(neighbor);
            }
        }

        // Convert Step nodes to AuthFlowStepDefinitions
        var steps = new List<AuthFlowStepDefinition>();
        int order = 1;
        foreach (var node in sorted)
        {
            if (node.NodeType == FlowNodeType.Step && !string.IsNullOrWhiteSpace(node.StepType))
            {
                // Build condition from incoming Condition node edges
                string? condition = null;
                var incomingEdges = edges.Where(e => e.TargetNodeId == node.Id).ToList();
                foreach (var ie in incomingEdges)
                {
                    var sourceNode = nodes.FirstOrDefault(n => n.Id == ie.SourceNodeId);
                    if (sourceNode?.NodeType == FlowNodeType.Condition && !string.IsNullOrWhiteSpace(ie.Condition))
                    {
                        condition = ie.Condition;
                        break;
                    }
                }

                // Parse config from JSON
                Dictionary<string, string>? config = null;
                if (!string.IsNullOrWhiteSpace(node.ConfigJson))
                {
                    try
                    {
                        config = JsonSerializer.Deserialize<Dictionary<string, string>>(node.ConfigJson);
                    }
                    catch (JsonException) { /* ignore bad config */ }
                }

                steps.Add(new AuthFlowStepDefinition(node.StepType, order++, condition, config));
            }
        }

        // Update the flow's StepsJson
        flow.StepsJson = JsonSerializer.Serialize(steps, new JsonSerializerOptions
        {
            PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
            WriteIndented = false
        });
        flow.UpdatedAt = DateTimeOffset.UtcNow;
        await _db.SaveChangesAsync(ct);

        return steps;
    }

    private static FlowNodeDto MapNodeDto(FlowNode n) => new(
        n.Id, n.NodeType.ToString(), n.Label, n.PositionX, n.PositionY,
        n.StepType, n.ConfigJson,
        n.ExpressionLanguage?.ToString(), n.Expression);

    private static FlowEdgeDto MapEdgeDto(FlowEdge e) => new(
        e.Id, e.SourceNodeId, e.TargetNodeId, e.Label, e.Condition, e.IsDefault);
}
