using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// Manages the script library — CRUD for <see cref="ScriptDefinition"/>,
/// execution with audit logging, and security policy management.
/// </summary>
public sealed class ScriptLibraryService : IScriptLibraryService
{
    private readonly GatekeeperDbContext _db;
    private readonly ITenantProvider _tenantProvider;
    private readonly IEnumerable<IScriptEngine> _engines;
    private readonly IEventPublisher _eventPublisher;
    private readonly ILogger<ScriptLibraryService> _logger;

    /// <summary>Initializes a new instance of <see cref="ScriptLibraryService"/>.</summary>
    public ScriptLibraryService(
        GatekeeperDbContext db,
        ITenantProvider tenantProvider,
        IEnumerable<IScriptEngine> engines,
        IEventPublisher eventPublisher,
        ILogger<ScriptLibraryService> logger)
    {
        _db = db;
        _tenantProvider = tenantProvider;
        _engines = engines;
        _eventPublisher = eventPublisher;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<List<ScriptDefinitionDto>> ListScriptsAsync(CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        var scripts = await _db.ScriptDefinitions
            .Where(s => s.TenantId == tenantId)
            .OrderBy(s => s.Name)
            .ToListAsync(ct);

        return scripts.Select(ToDto).ToList();
    }

    /// <inheritdoc />
    public async Task<ScriptDefinitionDto?> GetScriptAsync(Guid id, CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        var script = await _db.ScriptDefinitions
            .FirstOrDefaultAsync(s => s.Id == id && s.TenantId == tenantId, ct);

        return script == null ? null : ToDto(script);
    }

    /// <inheritdoc />
    public async Task<ScriptDefinitionDto> CreateScriptAsync(SaveScriptRequest request, CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        // Check if approval is required
        var policy = await _db.ScriptSecurityPolicies
            .FirstOrDefaultAsync(p => p.TenantId == tenantId, ct);

        var script = new ScriptDefinition
        {
            Id = Guid.NewGuid(),
            TenantId = tenantId,
            Name = request.Name,
            Description = request.Description,
            Language = Enum.Parse<ExpressionLanguage>(request.Language, ignoreCase: true),
            SourceCode = request.SourceCode,
            IsActive = request.IsActive,
            MaxExecutionMs = request.MaxExecutionMs > 0 ? request.MaxExecutionMs : 5000,
            MaxMemoryMb = request.MaxMemoryMb > 0 ? request.MaxMemoryMb : 16,
            AllowedModulesJson = request.AllowedModulesJson ?? "[]",
            ApprovalStatus = policy?.RequireApproval == true
                ? ScriptApprovalStatus.Pending
                : ScriptApprovalStatus.Approved,
            CreatedAt = DateTimeOffset.UtcNow,
            UpdatedAt = DateTimeOffset.UtcNow
        };

        _db.ScriptDefinitions.Add(script);
        await _db.SaveChangesAsync(ct);

        await PublishEventAsync(EventType.ScriptCreated, tenantId, "ScriptDefinition", script.Id.ToString(),
            $"Script '{script.Name}' created ({script.Language})");

        return ToDto(script);
    }

    /// <inheritdoc />
    public async Task<ScriptDefinitionDto?> UpdateScriptAsync(Guid id, SaveScriptRequest request, CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        var script = await _db.ScriptDefinitions
            .FirstOrDefaultAsync(s => s.Id == id && s.TenantId == tenantId, ct);

        if (script == null) return null;

        script.Name = request.Name;
        script.Description = request.Description;
        script.Language = Enum.Parse<ExpressionLanguage>(request.Language, ignoreCase: true);
        script.SourceCode = request.SourceCode;
        script.IsActive = request.IsActive;
        script.MaxExecutionMs = request.MaxExecutionMs > 0 ? request.MaxExecutionMs : script.MaxExecutionMs;
        script.MaxMemoryMb = request.MaxMemoryMb > 0 ? request.MaxMemoryMb : script.MaxMemoryMb;
        script.AllowedModulesJson = request.AllowedModulesJson ?? script.AllowedModulesJson;
        script.UpdatedAt = DateTimeOffset.UtcNow;

        await _db.SaveChangesAsync(ct);

        await PublishEventAsync(EventType.ScriptUpdated, tenantId, "ScriptDefinition", script.Id.ToString(),
            $"Script '{script.Name}' updated");

        return ToDto(script);
    }

    /// <inheritdoc />
    public async Task<bool> DeleteScriptAsync(Guid id, CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        var script = await _db.ScriptDefinitions
            .FirstOrDefaultAsync(s => s.Id == id && s.TenantId == tenantId, ct);

        if (script == null) return false;

        _db.ScriptDefinitions.Remove(script);
        await _db.SaveChangesAsync(ct);

        await PublishEventAsync(EventType.ScriptDeleted, tenantId, "ScriptDefinition", id.ToString(),
            $"Script '{script.Name}' deleted");

        return true;
    }

    /// <inheritdoc />
    public async Task<ScriptExecutionResult> ExecuteScriptAsync(Guid scriptId, ScriptContext context, CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        var script = await _db.ScriptDefinitions
            .FirstOrDefaultAsync(s => s.Id == scriptId && s.TenantId == tenantId, ct);

        if (script == null)
            return new ScriptExecutionResult(false, null, "Script not found", 0, null);

        if (!script.IsActive)
            return new ScriptExecutionResult(false, null, "Script is not active", 0, null);

        if (script.ApprovalStatus != ScriptApprovalStatus.Approved)
            return new ScriptExecutionResult(false, null, $"Script is {script.ApprovalStatus} — must be approved before execution", 0, null);

        var engine = _engines.FirstOrDefault(e => e.Language == script.Language);
        if (engine == null)
            return new ScriptExecutionResult(false, null, $"No engine registered for language: {script.Language}", 0, null);

        var sw = Stopwatch.StartNew();
        ScriptExecutionResult result = await engine.ExecuteAsync(
            script.SourceCode, context, script.MaxExecutionMs, script.MaxMemoryMb, ct);
        sw.Stop();

        // Audit log
        var log = new ScriptExecutionLog
        {
            Id = Guid.NewGuid(),
            ScriptId = scriptId,
            TenantId = tenantId,
            StartedAt = DateTimeOffset.UtcNow.AddMilliseconds(-sw.ElapsedMilliseconds),
            CompletedAt = DateTimeOffset.UtcNow,
            DurationMs = (int)sw.ElapsedMilliseconds,
            Success = result.Success,
            ErrorMessage = result.Error,
            InputHash = ComputeHash(context),
            OutputHash = result.Output != null ? ComputeHash(result.Output) : null
        };

        _db.ScriptExecutionLogs.Add(log);
        await _db.SaveChangesAsync(ct);

        var eventType = result.Success ? EventType.ScriptExecuted : EventType.ScriptFailed;
        await PublishEventAsync(eventType, tenantId, "ScriptDefinition", scriptId.ToString(),
            $"Script '{script.Name}' {(result.Success ? "executed" : "failed")} in {sw.ElapsedMilliseconds}ms");

        return result;
    }

    /// <inheritdoc />
    public async Task<ScriptExecutionResult> TestScriptAsync(
        ExpressionLanguage language, string sourceCode, ScriptContext context, CancellationToken ct)
    {
        var engine = _engines.FirstOrDefault(e => e.Language == language);
        if (engine == null)
            return new ScriptExecutionResult(false, null, $"No engine registered for language: {language}", 0, null);

        return await engine.ExecuteAsync(sourceCode, context, 5000, 16, ct);
    }

    /// <inheritdoc />
    public async Task<ScriptSecurityPolicyDto?> GetSecurityPolicyAsync(CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        var policy = await _db.ScriptSecurityPolicies
            .FirstOrDefaultAsync(p => p.TenantId == tenantId, ct);

        return policy == null ? null : ToPolicyDto(policy);
    }

    /// <inheritdoc />
    public async Task<ScriptSecurityPolicyDto> SaveSecurityPolicyAsync(SaveScriptSecurityPolicyRequest request, CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        var policy = await _db.ScriptSecurityPolicies
            .FirstOrDefaultAsync(p => p.TenantId == tenantId, ct);

        if (policy == null)
        {
            policy = new ScriptSecurityPolicy
            {
                Id = Guid.NewGuid(),
                TenantId = tenantId
            };
            _db.ScriptSecurityPolicies.Add(policy);
        }

        policy.MaxExecutionMs = request.MaxExecutionMs > 0 ? request.MaxExecutionMs : policy.MaxExecutionMs;
        policy.MaxMemoryMb = request.MaxMemoryMb > 0 ? request.MaxMemoryMb : policy.MaxMemoryMb;
        policy.AllowedModulesJson = request.AllowedModulesJson ?? policy.AllowedModulesJson;
        policy.DeniedOperationsJson = request.DeniedOperationsJson ?? policy.DeniedOperationsJson;
        policy.RequireApproval = request.RequireApproval;
        policy.SignatureRequired = request.SignatureRequired;
        policy.UpdatedAt = DateTimeOffset.UtcNow;

        await _db.SaveChangesAsync(ct);

        await PublishEventAsync(EventType.ScriptSecurityPolicyChanged, tenantId, "ScriptSecurityPolicy",
            policy.Id.ToString(), "Script security policy updated");

        return ToPolicyDto(policy);
    }

    /// <inheritdoc />
    public async Task<bool> ApproveScriptAsync(Guid id, CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        var script = await _db.ScriptDefinitions
            .FirstOrDefaultAsync(s => s.Id == id && s.TenantId == tenantId, ct);

        if (script == null || script.ApprovalStatus != ScriptApprovalStatus.Pending)
            return false;

        script.ApprovalStatus = ScriptApprovalStatus.Approved;
        script.UpdatedAt = DateTimeOffset.UtcNow;
        await _db.SaveChangesAsync(ct);

        await PublishEventAsync(EventType.ScriptApproved, tenantId, "ScriptDefinition", id.ToString(),
            $"Script '{script.Name}' approved");

        return true;
    }

    /// <inheritdoc />
    public async Task<bool> RejectScriptAsync(Guid id, CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        var script = await _db.ScriptDefinitions
            .FirstOrDefaultAsync(s => s.Id == id && s.TenantId == tenantId, ct);

        if (script == null || script.ApprovalStatus != ScriptApprovalStatus.Pending)
            return false;

        script.ApprovalStatus = ScriptApprovalStatus.Rejected;
        script.UpdatedAt = DateTimeOffset.UtcNow;
        await _db.SaveChangesAsync(ct);

        await PublishEventAsync(EventType.ScriptRejected, tenantId, "ScriptDefinition", id.ToString(),
            $"Script '{script.Name}' rejected");

        return true;
    }

    /// <inheritdoc />
    public async Task<List<ScriptExecutionLogDto>> GetExecutionLogsAsync(Guid scriptId, CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        var logs = await _db.ScriptExecutionLogs
            .Where(l => l.ScriptId == scriptId && l.TenantId == tenantId)
            .OrderByDescending(l => l.StartedAt)
            .Take(100)
            .ToListAsync(ct);

        return logs.Select(l => new ScriptExecutionLogDto(
            l.Id, l.ScriptId, l.StartedAt, l.CompletedAt,
            l.DurationMs, l.Success, l.ErrorMessage)).ToList();
    }

    // ── Mapping helpers ──────────────────────────────────────────

    private static ScriptDefinitionDto ToDto(ScriptDefinition s) =>
        new(s.Id, s.TenantId, s.Name, s.Description, s.Language.ToString(),
            s.SourceCode, s.IsActive, s.MaxExecutionMs, s.MaxMemoryMb,
            s.AllowedModulesJson, s.ApprovalStatus.ToString(),
            s.CreatedAt, s.UpdatedAt);

    private static ScriptSecurityPolicyDto ToPolicyDto(ScriptSecurityPolicy p) =>
        new(p.Id, p.TenantId, p.MaxExecutionMs, p.MaxMemoryMb,
            p.AllowedModulesJson, p.DeniedOperationsJson,
            p.RequireApproval, p.SignatureRequired);

    private static string ComputeHash(object value)
    {
        string json = JsonSerializer.Serialize(value);
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(json));
        return Convert.ToHexStringLower(hash);
    }

    private async Task PublishEventAsync(EventType eventType, Guid tenantId, string targetType, string targetId, string description)
    {
        try
        {
            await _eventPublisher.PublishAsync(new DomainEvent(
                Id: Guid.NewGuid(),
                EventType: eventType,
                TenantId: tenantId == Guid.Empty ? null : tenantId,
                ActorType: ActorType.System,
                ActorId: null,
                TargetType: targetType,
                TargetId: targetId,
                Timestamp: DateTimeOffset.UtcNow,
                CorrelationId: null,
                Data: new Dictionary<string, object> { ["description"] = description }
            ), CancellationToken.None);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to publish {EventType} event for {TargetType}/{TargetId}",
                eventType, targetType, targetId);
        }
    }
}
