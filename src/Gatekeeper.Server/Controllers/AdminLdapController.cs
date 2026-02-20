using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Infrastructure.Persistence;
using Gatekeeper.Server.Attributes;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Admin API for LDAP/Active Directory connection management including CRUD operations,
/// connection testing, and directory synchronization control.
/// </summary>
[FeatureGate(FeatureGateKeys.Ldap)]
[ApiController]
[Route("api/v1/admin/ldap")]
public sealed class AdminLdapController : ControllerBase
{
    private readonly ILdapConnectionManager _ldapConnectionManager;
    private readonly IDirectorySyncService _directorySyncService;
    private readonly ITenantProvider _tenantProvider;
    private readonly GatekeeperDbContext _db;
    private readonly ILogger<AdminLdapController> _logger;

    public AdminLdapController(
        ILdapConnectionManager ldapConnectionManager,
        IDirectorySyncService directorySyncService,
        ITenantProvider tenantProvider,
        GatekeeperDbContext db,
        ILogger<AdminLdapController> logger)
    {
        _ldapConnectionManager = ldapConnectionManager;
        _directorySyncService = directorySyncService;
        _tenantProvider = tenantProvider;
        _db = db;
        _logger = logger;
    }

    /// <summary>Lists all LDAP connection configurations.</summary>
    [HttpGet("connections")]
    public async Task<IActionResult> ListConnections(CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        List<LdapConnectionConfig> connections = await _db.LdapConnectionConfigs
            .Where(c => c.TenantId == tenantId)
            .OrderBy(c => c.CreatedAt)
            .ToListAsync(ct);

        return Ok(connections.Select(MapConnectionToResponse));
    }

    /// <summary>Gets an LDAP connection configuration by ID.</summary>
    [HttpGet("connections/{id:guid}")]
    public async Task<IActionResult> GetConnection(Guid id, CancellationToken ct)
    {
        LdapConnectionConfig? config = await _db.LdapConnectionConfigs
            .FirstOrDefaultAsync(c => c.Id == id, ct);

        if (config is null)
            return NotFound(ProblemDetailsFor(404, "LDAP connection not found."));

        return Ok(MapConnectionToResponse(config));
    }

    /// <summary>Creates a new LDAP connection configuration.</summary>
    [HttpPost("connections")]
    public async Task<IActionResult> CreateConnection(
        [FromBody] CreateLdapConnectionRequest request, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(request.Host))
            return BadRequest(ProblemDetailsFor(400, "host is required."));

        if (string.IsNullOrWhiteSpace(request.BaseDn))
            return BadRequest(ProblemDetailsFor(400, "base_dn is required."));

        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        var config = new LdapConnectionConfig
        {
            Id = Guid.NewGuid(),
            TenantId = tenantId,
            Name = request.Name,
            Host = request.Host,
            Port = request.Port,
            BaseDn = request.BaseDn,
            BindDn = request.BindDn,
            BindCredentialEncrypted = request.BindCredential, // TODO: Encrypt via IKeyEncryptionService
            UseTls = request.UseTls,
            UseStartTls = request.UseStartTls,
            SearchFilter = request.SearchFilter ?? "(uid={0})",
            UserSearchBase = request.UserSearchBase,
            GroupSearchBase = request.GroupSearchBase,
            AttributeMappingsJson = request.AttributeMappingsJson,
            SyncIntervalMinutes = request.SyncIntervalMinutes ?? 60,
            IsActive = true,
            CreatedAt = DateTimeOffset.UtcNow,
            UpdatedAt = DateTimeOffset.UtcNow
        };

        _db.LdapConnectionConfigs.Add(config);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("Created LDAP connection {ConnectionId} for host {Host}",
            config.Id, config.Host);

        return CreatedAtAction(
            nameof(GetConnection),
            new { id = config.Id },
            MapConnectionToResponse(config));
    }

    /// <summary>Updates an existing LDAP connection configuration.</summary>
    [HttpPut("connections/{id:guid}")]
    public async Task<IActionResult> UpdateConnection(
        Guid id, [FromBody] UpdateLdapConnectionRequest request, CancellationToken ct)
    {
        LdapConnectionConfig? config = await _db.LdapConnectionConfigs
            .FirstOrDefaultAsync(c => c.Id == id, ct);

        if (config is null)
            return NotFound(ProblemDetailsFor(404, "LDAP connection not found."));

        if (request.Name is not null) config.Name = request.Name;
        if (request.Host is not null) config.Host = request.Host;
        if (request.Port.HasValue) config.Port = request.Port.Value;
        if (request.BaseDn is not null) config.BaseDn = request.BaseDn;
        if (request.BindDn is not null) config.BindDn = request.BindDn;
        if (request.BindCredential is not null) config.BindCredentialEncrypted = request.BindCredential;
        if (request.UseTls.HasValue) config.UseTls = request.UseTls.Value;
        if (request.UseStartTls.HasValue) config.UseStartTls = request.UseStartTls.Value;
        if (request.SearchFilter is not null) config.SearchFilter = request.SearchFilter;
        if (request.UserSearchBase is not null) config.UserSearchBase = request.UserSearchBase;
        if (request.GroupSearchBase is not null) config.GroupSearchBase = request.GroupSearchBase;
        if (request.AttributeMappingsJson is not null) config.AttributeMappingsJson = request.AttributeMappingsJson;
        if (request.SyncIntervalMinutes.HasValue) config.SyncIntervalMinutes = request.SyncIntervalMinutes.Value;
        if (request.IsActive.HasValue) config.IsActive = request.IsActive.Value;

        config.UpdatedAt = DateTimeOffset.UtcNow;
        await _db.SaveChangesAsync(ct);

        return Ok(MapConnectionToResponse(config));
    }

    /// <summary>Deletes an LDAP connection configuration.</summary>
    [HttpDelete("connections/{id:guid}")]
    public async Task<IActionResult> DeleteConnection(Guid id, CancellationToken ct)
    {
        LdapConnectionConfig? config = await _db.LdapConnectionConfigs
            .FirstOrDefaultAsync(c => c.Id == id, ct);

        if (config is null)
            return NotFound(ProblemDetailsFor(404, "LDAP connection not found."));

        _db.LdapConnectionConfigs.Remove(config);
        await _db.SaveChangesAsync(ct);

        return NoContent();
    }

    /// <summary>Tests an LDAP connection by attempting to bind to the server.</summary>
    [HttpPost("connections/{id:guid}/test")]
    public async Task<IActionResult> TestConnection(Guid id, CancellationToken ct)
    {
        LdapConnectionConfig? config = await _db.LdapConnectionConfigs
            .FirstOrDefaultAsync(c => c.Id == id, ct);

        if (config is null)
            return NotFound(ProblemDetailsFor(404, "LDAP connection not found."));

        try
        {
            LdapConnectionTestResult result = await _ldapConnectionManager.TestConnectionAsync(
                config, ct);

            return Ok(result);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "LDAP connection test failed for {ConnectionId}", id);
            return Ok(new LdapConnectionTestResult
            {
                Success = false,
                Message = $"Connection test failed: {ex.Message}",
                BaseDnValid = false
            });
        }
    }

    /// <summary>Triggers an immediate directory synchronization for the specified connection.</summary>
    [HttpPost("connections/{id:guid}/sync")]
    public async Task<IActionResult> TriggerSync(
        Guid id,
        [FromQuery] bool fullSync = false,
        CancellationToken ct = default)
    {
        LdapConnectionConfig? config = await _db.LdapConnectionConfigs
            .FirstOrDefaultAsync(c => c.Id == id, ct);

        if (config is null)
            return NotFound(ProblemDetailsFor(404, "LDAP connection not found."));

        if (!config.IsActive)
            return BadRequest(ProblemDetailsFor(400, "Cannot sync an inactive LDAP connection."));

        try
        {
            DirectorySyncResult result = await _directorySyncService.SyncAsync(id, fullSync, ct);

            return Ok(new
            {
                result.Id,
                ConnectionId = result.LdapConnectionConfigId,
                Status = result.Status.ToString(),
                result.UsersCreated,
                result.UsersUpdated,
                result.UsersDisabled,
                result.GroupsCreated,
                result.GroupsUpdated,
                result.ErrorMessage,
                result.StartedAt,
                result.CompletedAt
            });
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Directory sync failed for connection {ConnectionId}", id);
            return BadRequest(ProblemDetailsFor(400, $"Sync failed: {ex.Message}"));
        }
    }

    /// <summary>Gets the last synchronization result for the specified LDAP connection.</summary>
    [HttpGet("connections/{id:guid}/sync-status")]
    public async Task<IActionResult> GetSyncStatus(Guid id, CancellationToken ct)
    {
        LdapConnectionConfig? config = await _db.LdapConnectionConfigs
            .FirstOrDefaultAsync(c => c.Id == id, ct);

        if (config is null)
            return NotFound(ProblemDetailsFor(404, "LDAP connection not found."));

        DirectorySyncResult? lastSync = await _directorySyncService.GetLastSyncResultAsync(id, ct);

        if (lastSync is null)
        {
            return Ok(new DirectorySyncStatusDto
            {
                ConnectionId = id,
                Status = "NeverSynced",
                UsersCreated = 0,
                UsersUpdated = 0
            });
        }

        return Ok(new DirectorySyncStatusDto
        {
            ConnectionId = id,
            Status = lastSync.Status.ToString(),
            LastSyncAt = lastSync.CompletedAt ?? lastSync.StartedAt,
            UsersCreated = lastSync.UsersCreated,
            UsersUpdated = lastSync.UsersUpdated,
            ErrorMessage = lastSync.ErrorMessage
        });
    }

    // ── Helpers ──────────────────────────────────────────────────────

    private static object MapConnectionToResponse(LdapConnectionConfig c) => new
    {
        c.Id,
        c.TenantId,
        c.Name,
        c.Host,
        c.Port,
        c.BaseDn,
        c.BindDn,
        // Never expose encrypted credentials
        HasBindCredential = !string.IsNullOrEmpty(c.BindCredentialEncrypted),
        c.UseTls,
        c.UseStartTls,
        c.SearchFilter,
        c.UserSearchBase,
        c.GroupSearchBase,
        c.AttributeMappingsJson,
        c.SyncIntervalMinutes,
        c.IsActive,
        c.CreatedAt,
        c.UpdatedAt
    };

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

// ── Request DTOs ────────────────────────────────────────────────────

/// <summary>Request DTO for creating an LDAP connection configuration.</summary>
public sealed record CreateLdapConnectionRequest
{
    public string Name { get; init; } = string.Empty;
    public string Host { get; init; } = string.Empty;
    public int Port { get; init; } = 389;
    public string BaseDn { get; init; } = string.Empty;
    public string? BindDn { get; init; }
    public string? BindCredential { get; init; }
    public bool UseTls { get; init; }
    public bool UseStartTls { get; init; }
    public string? SearchFilter { get; init; }
    public string? UserSearchBase { get; init; }
    public string? GroupSearchBase { get; init; }
    public string? AttributeMappingsJson { get; init; }
    public int? SyncIntervalMinutes { get; init; }
}

/// <summary>Request DTO for updating an LDAP connection configuration.</summary>
public sealed record UpdateLdapConnectionRequest
{
    public string? Name { get; init; }
    public string? Host { get; init; }
    public int? Port { get; init; }
    public string? BaseDn { get; init; }
    public string? BindDn { get; init; }
    public string? BindCredential { get; init; }
    public bool? UseTls { get; init; }
    public bool? UseStartTls { get; init; }
    public string? SearchFilter { get; init; }
    public string? UserSearchBase { get; init; }
    public string? GroupSearchBase { get; init; }
    public string? AttributeMappingsJson { get; init; }
    public int? SyncIntervalMinutes { get; init; }
    public bool? IsActive { get; init; }
}
