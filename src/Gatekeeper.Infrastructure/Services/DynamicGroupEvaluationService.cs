using Gatekeeper.Core.Interfaces;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// Orchestrates re-evaluation of all dynamic groups or individual groups on demand.
/// Consumed by <see cref="Gatekeeper.Server.HostedServices.DynamicGroupEvaluationHostedService"/>
/// to keep dynamic membership up to date as user attributes change.
/// </summary>
public sealed class DynamicGroupEvaluationService : IDynamicGroupEvaluationService
{
    private readonly GatekeeperDbContext _db;
    private readonly IDynamicGroupService _dynamicGroupService;
    private readonly ILogger<DynamicGroupEvaluationService> _logger;

    /// <summary>
    /// Initializes a new instance of <see cref="DynamicGroupEvaluationService"/>.
    /// </summary>
    public DynamicGroupEvaluationService(
        GatekeeperDbContext db,
        IDynamicGroupService dynamicGroupService,
        ILogger<DynamicGroupEvaluationService> logger)
    {
        _db = db;
        _dynamicGroupService = dynamicGroupService;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task EvaluateAllDynamicGroupsAsync(CancellationToken ct)
    {
        List<Guid> dynamicGroupIds = await _db.Groups
            .AsNoTracking()
            .Where(g => g.IsDynamic && g.IsActive)
            .Select(g => g.Id)
            .ToListAsync(ct);

        if (dynamicGroupIds.Count == 0)
        {
            _logger.LogDebug("No active dynamic groups found — skipping evaluation cycle");
            return;
        }

        _logger.LogInformation(
            "Starting dynamic group evaluation cycle for {Count} group(s)",
            dynamicGroupIds.Count);

        int succeeded = 0;
        int failed = 0;

        foreach (Guid groupId in dynamicGroupIds)
        {
            if (ct.IsCancellationRequested)
            {
                _logger.LogInformation(
                    "Dynamic group evaluation cycle cancelled after {Succeeded} of {Total} groups",
                    succeeded, dynamicGroupIds.Count);
                break;
            }

            try
            {
                await EvaluateGroupAsync(groupId, ct);
                succeeded++;
            }
            catch (Exception ex)
            {
                failed++;
                _logger.LogError(ex,
                    "Failed to sync dynamic group {GroupId} — continuing with remaining groups",
                    groupId);
            }
        }

        _logger.LogInformation(
            "Dynamic group evaluation cycle complete: {Succeeded} succeeded, {Failed} failed",
            succeeded, failed);
    }

    /// <inheritdoc />
    public async Task EvaluateGroupAsync(Guid groupId, CancellationToken ct)
    {
        _logger.LogDebug("Evaluating dynamic group {GroupId}", groupId);
        await _dynamicGroupService.SyncDynamicGroupMembersAsync(groupId, ct);
        _logger.LogDebug("Finished evaluating dynamic group {GroupId}", groupId);
    }
}
