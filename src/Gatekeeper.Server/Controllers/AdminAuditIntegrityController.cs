using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models.Dtos;
using Microsoft.AspNetCore.Mvc;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Admin API for audit log tamper detection via hash chain verification.
/// Errors use RFC 7807 Problem Details format.
/// </summary>
[ApiController]
[Route("api/v1/admin/audit")]
public sealed class AdminAuditIntegrityController : ControllerBase
{
    private readonly ILogIntegrityService _logIntegrityService;
    private readonly IEventPublisher _eventPublisher;
    private readonly ITenantProvider _tenantProvider;
    private readonly ILogger<AdminAuditIntegrityController> _logger;

    /// <summary>
    /// Initializes a new instance of <see cref="AdminAuditIntegrityController"/>.
    /// </summary>
    public AdminAuditIntegrityController(
        ILogIntegrityService logIntegrityService,
        IEventPublisher eventPublisher,
        ITenantProvider tenantProvider,
        ILogger<AdminAuditIntegrityController> logger)
    {
        _logIntegrityService = logIntegrityService;
        _eventPublisher = eventPublisher;
        _tenantProvider = tenantProvider;
        _logger = logger;
    }

    /// <summary>
    /// Runs an integrity verification check on the audit log hash chain.
    /// Optionally filters by date range.
    /// </summary>
    /// <param name="from">Optional start date for the check (inclusive, ISO 8601).</param>
    /// <param name="to">Optional end date for the check (inclusive, ISO 8601).</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The integrity check result including counts and any tampered entry IDs.</returns>
    [HttpGet("integrity-check")]
    [Produces("application/json")]
    public async Task<IActionResult> IntegrityCheck(
        [FromQuery] DateTime? from,
        [FromQuery] DateTime? to,
        CancellationToken ct = default)
    {
        _logger.LogInformation(
            "Audit log integrity check requested (from={From}, to={To})",
            from?.ToString("o"),
            to?.ToString("o"));

        LogIntegrityCheckResult result = await _logIntegrityService.VerifyIntegrityAsync(from, to, ct);

        // Publish event for audit trail
        await _eventPublisher.PublishAsync(new DomainEvent(
            Id: Guid.NewGuid(),
            EventType: EventType.LogIntegrityCheckPerformed,
            TenantId: _tenantProvider.GetCurrentTenantId(),
            ActorType: ActorType.Admin,
            ActorId: null,
            TargetType: "AuditLog",
            TargetId: null,
            Timestamp: DateTimeOffset.UtcNow,
            CorrelationId: null,
            Data: new Dictionary<string, object>
            {
                ["is_valid"] = result.IsValid,
                ["total_checked"] = result.TotalChecked,
                ["valid_count"] = result.ValidCount,
                ["invalid_count"] = result.InvalidCount,
                ["tampered_count"] = result.TamperedEntryIds.Count
            }
        ), ct);

        return Ok(new
        {
            is_valid = result.IsValid,
            total_checked = result.TotalChecked,
            valid_count = result.ValidCount,
            invalid_count = result.InvalidCount,
            tampered_entry_ids = result.TamperedEntryIds
        });
    }
}
