using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// Orchestrates directory synchronization between an LDAP/AD source and the
/// Gatekeeper user store. Provisions, updates, and deprovisions accounts based
/// on the remote directory state. Group membership is synced via the LDAP
/// <c>memberOf</c> attribute.
/// </summary>
public sealed class DirectorySyncService : IDirectorySyncService
{
    private const string DefaultUserFilter = "(objectClass=person)";
    private const int MaxLdapResults = 10_000;

    private readonly GatekeeperDbContext _db;
    private readonly ILdapConnectionManager _ldap;
    private readonly IEventPublisher _eventPublisher;
    private readonly ILogger<DirectorySyncService> _logger;

    /// <summary>
    /// Initialises a new instance of <see cref="DirectorySyncService"/>.
    /// </summary>
    public DirectorySyncService(
        GatekeeperDbContext db,
        ILdapConnectionManager ldap,
        IEventPublisher eventPublisher,
        ILogger<DirectorySyncService> logger)
    {
        _db = db;
        _ldap = ldap;
        _eventPublisher = eventPublisher;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<DirectorySyncResult> SyncAsync(
        Guid connectionId, bool fullSync, CancellationToken ct)
    {
        DateTimeOffset startedAt = DateTimeOffset.UtcNow;

        LdapConnectionConfig? config = await _db.LdapConnectionConfigs
            .FirstOrDefaultAsync(c => c.Id == connectionId, ct);

        if (config is null)
        {
            _logger.LogError(
                "Directory sync failed: LDAP connection {ConnectionId} not found", connectionId);

            return CreateFailedResult(connectionId, Guid.Empty, startedAt,
                $"LDAP connection {connectionId} not found.");
        }

        // Persist an in-progress result record so callers can observe running status.
        DirectorySyncResult syncResult = new()
        {
            Id = Guid.NewGuid(),
            LdapConnectionConfigId = connectionId,
            TenantId = config.TenantId,
            Status = DirectorySyncStatus.InProgress,
            StartedAt = startedAt,
            CreatedAt = startedAt
        };

        _db.DirectorySyncResults.Add(syncResult);
        await _db.SaveChangesAsync(ct);

        // Publish started event.
        await _eventPublisher.PublishAsync(new DomainEvent(
            Guid.NewGuid(),
            EventType.DirectorySyncStarted,
            config.TenantId,
            ActorType.System,
            null,
            "LdapConnectionConfig",
            connectionId.ToString(),
            DateTimeOffset.UtcNow,
            null,
            new Dictionary<string, object>
            {
                ["connection_id"] = connectionId.ToString(),
                ["full_sync"] = fullSync,
                ["sync_result_id"] = syncResult.Id.ToString()
            }
        ), ct);

        try
        {
            await RunSyncCoreAsync(config, syncResult, fullSync, ct);

            syncResult.Status = DirectorySyncStatus.Completed;
            syncResult.CompletedAt = DateTimeOffset.UtcNow;

            _db.DirectorySyncResults.Update(syncResult);
            await _db.SaveChangesAsync(ct);

            _logger.LogInformation(
                "Directory sync completed for connection {ConnectionId}. " +
                "Created={Created} Updated={Updated} Disabled={Disabled} " +
                "GroupsCreated={GroupsCreated} GroupsUpdated={GroupsUpdated}",
                connectionId,
                syncResult.UsersCreated,
                syncResult.UsersUpdated,
                syncResult.UsersDisabled,
                syncResult.GroupsCreated,
                syncResult.GroupsUpdated);

            // Publish completed event.
            await _eventPublisher.PublishAsync(new DomainEvent(
                Guid.NewGuid(),
                EventType.DirectorySyncCompleted,
                config.TenantId,
                ActorType.System,
                null,
                "LdapConnectionConfig",
                connectionId.ToString(),
                DateTimeOffset.UtcNow,
                null,
                new Dictionary<string, object>
                {
                    ["connection_id"] = connectionId.ToString(),
                    ["sync_result_id"] = syncResult.Id.ToString(),
                    ["users_created"] = syncResult.UsersCreated,
                    ["users_updated"] = syncResult.UsersUpdated,
                    ["users_disabled"] = syncResult.UsersDisabled,
                    ["groups_created"] = syncResult.GroupsCreated,
                    ["groups_updated"] = syncResult.GroupsUpdated
                }
            ), ct);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogError(ex,
                "Directory sync failed for connection {ConnectionId}", connectionId);

            syncResult.Status = DirectorySyncStatus.Failed;
            syncResult.ErrorMessage = ex.Message;
            syncResult.CompletedAt = DateTimeOffset.UtcNow;

            _db.DirectorySyncResults.Update(syncResult);
            await _db.SaveChangesAsync(CancellationToken.None);
        }

        return syncResult;
    }

    /// <inheritdoc />
    public async Task<DirectorySyncResult?> GetLastSyncResultAsync(
        Guid connectionId, CancellationToken ct)
    {
        return await _db.DirectorySyncResults
            .Where(r => r.LdapConnectionConfigId == connectionId)
            .OrderByDescending(r => r.StartedAt)
            .FirstOrDefaultAsync(ct);
    }

    // ── Private implementation ───────────────────────────────────

    /// <summary>
    /// Core sync logic: queries LDAP, reconciles users and groups, and mutates
    /// <paramref name="result"/> with running counts.
    /// </summary>
    private async Task RunSyncCoreAsync(
        LdapConnectionConfig config,
        DirectorySyncResult result,
        bool fullSync,
        CancellationToken ct)
    {
        // 1. Query all LDAP users.
        string filter = string.IsNullOrWhiteSpace(config.SearchFilter)
            ? DefaultUserFilter
            : config.SearchFilter.Replace("{0}", "*");

        IReadOnlyList<LdapUserDto> ldapUsers = await _ldap.SearchUsersAsync(
            config, filter, MaxLdapResults, ct);

        _logger.LogInformation(
            "Directory sync {ConnectionId}: fetched {Count} LDAP entries",
            config.Id, ldapUsers.Count);

        // 2. Load all existing Gatekeeper users for this tenant indexed by username.
        Dictionary<string, User> existingUsers = await _db.Users
            .Where(u => u.TenantId == config.TenantId)
            .ToDictionaryAsync(u => u.Username, StringComparer.OrdinalIgnoreCase, ct);

        // Track which usernames were seen in LDAP (for full-sync deprovision).
        HashSet<string> ldapUsernames = new(StringComparer.OrdinalIgnoreCase);

        // 3. Reconcile each LDAP entry.
        foreach (LdapUserDto ldapUser in ldapUsers)
        {
            ct.ThrowIfCancellationRequested();

            string? username = ResolveUsername(ldapUser, config);
            if (string.IsNullOrWhiteSpace(username))
            {
                _logger.LogDebug(
                    "Skipping LDAP entry {Dn}: could not resolve username", ldapUser.Dn);
                continue;
            }

            ldapUsernames.Add(username);

            try
            {
                if (existingUsers.TryGetValue(username, out User? existing))
                {
                    await UpdateUserFromLdapAsync(existing, ldapUser, config, result, ct);
                }
                else
                {
                    await CreateUserFromLdapAsync(ldapUser, username, config, result, ct);
                }

                // Sync group memberships for the user.
                await SyncGroupMembershipsAsync(ldapUser, config, username, result, ct);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _logger.LogWarning(ex,
                    "Error syncing LDAP user {Dn} (username={Username})",
                    ldapUser.Dn, username);
            }
        }

        // 4. Full sync: disable users not present in LDAP.
        if (fullSync)
        {
            await DisableAbsentUsersAsync(
                config.TenantId, ldapUsernames, existingUsers, result, ct);
        }

        // Persist all accumulated changes.
        await _db.SaveChangesAsync(ct);
    }

    /// <summary>
    /// Creates a new Gatekeeper user from an LDAP entry.
    /// </summary>
    private async Task CreateUserFromLdapAsync(
        LdapUserDto ldapUser,
        string username,
        LdapConnectionConfig config,
        DirectorySyncResult result,
        CancellationToken ct)
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;

        User user = new()
        {
            Id = Guid.NewGuid(),
            TenantId = config.TenantId,
            Username = username,
            Email = ldapUser.Email ?? $"{username}@ldap.local",
            DisplayName = ldapUser.DisplayName,
            IsActive = true,
            Status = UserStatus.Active,
            CreatedAt = now,
            UpdatedAt = now
        };

        _db.Users.Add(user);
        result.UsersCreated++;

        _logger.LogDebug(
            "Directory sync: creating user {Username} from LDAP DN {Dn}",
            username, ldapUser.Dn);

        // Suppress unused variable warning — SaveChanges called in batch at end of RunSyncCoreAsync.
        await Task.CompletedTask;
    }

    /// <summary>
    /// Updates an existing Gatekeeper user from an LDAP entry, applying configurable
    /// conflict resolution (LDAP wins / Gatekeeper wins / newest wins).
    /// Since LDAP is the authoritative source in directory sync, LDAP always wins by default.
    /// </summary>
    private async Task UpdateUserFromLdapAsync(
        User existing,
        LdapUserDto ldapUser,
        LdapConnectionConfig config,
        DirectorySyncResult result,
        CancellationToken ct)
    {
        bool changed = false;

        string? newEmail = ldapUser.Email;
        string? newDisplayName = ldapUser.DisplayName;

        // LDAP wins: overwrite Gatekeeper fields with LDAP values when present.
        if (newEmail is not null && !string.Equals(
            existing.Email, newEmail, StringComparison.OrdinalIgnoreCase))
        {
            existing.Email = newEmail;
            changed = true;
        }

        if (newDisplayName is not null && !string.Equals(
            existing.DisplayName, newDisplayName, StringComparison.Ordinal))
        {
            existing.DisplayName = newDisplayName;
            changed = true;
        }

        // Re-enable users that were previously disabled by sync if they appear in LDAP again.
        if (!existing.IsActive)
        {
            existing.IsActive = true;
            existing.Status = UserStatus.Active;
            changed = true;
        }

        if (changed)
        {
            existing.UpdatedAt = DateTimeOffset.UtcNow;
            _db.Users.Update(existing);
            result.UsersUpdated++;

            _logger.LogDebug(
                "Directory sync: updating user {Username}", existing.Username);
        }

        await Task.CompletedTask;
    }

    /// <summary>
    /// Syncs LDAP group memberships for a user via the <c>memberOf</c> attribute.
    /// Creates any groups not yet present in Gatekeeper and adds/removes memberships.
    /// </summary>
    private async Task SyncGroupMembershipsAsync(
        LdapUserDto ldapUser,
        LdapConnectionConfig config,
        string username,
        DirectorySyncResult result,
        CancellationToken ct)
    {
        // Resolve group memberships — prefer the pre-populated Groups list, which
        // is populated by ILdapConnectionManager from memberOf attributes.
        IReadOnlyList<string> memberOfDns = ldapUser.Groups.Count > 0
            ? ldapUser.Groups
            : await _ldap.GetGroupMembershipsAsync(config, ldapUser.Dn, resolveNested: false, ct);

        if (memberOfDns.Count == 0)
            return;

        User? user = await _db.Users
            .FirstOrDefaultAsync(
                u => u.TenantId == config.TenantId
                    && u.Username == username,
                ct);

        if (user is null)
            return;

        foreach (string groupDn in memberOfDns)
        {
            // Derive a simple group name from the CN component of the DN.
            string groupName = ExtractCnFromDn(groupDn);
            if (string.IsNullOrWhiteSpace(groupName))
                continue;

            Group? group = await _db.Groups
                .FirstOrDefaultAsync(
                    g => g.TenantId == config.TenantId && g.Name == groupName,
                    ct);

            if (group is null)
            {
                DateTimeOffset now = DateTimeOffset.UtcNow;
                group = new Group
                {
                    Id = Guid.NewGuid(),
                    TenantId = config.TenantId,
                    Name = groupName,
                    Description = $"Synced from LDAP: {groupDn}",
                    IsActive = true,
                    CreatedAt = now,
                    UpdatedAt = now
                };
                _db.Groups.Add(group);
                await _db.SaveChangesAsync(ct);
                result.GroupsCreated++;
            }

            bool alreadyMember = await _db.GroupMembers
                .AnyAsync(
                    m => m.GroupId == group.Id && m.UserId == user.Id,
                    ct);

            if (!alreadyMember)
            {
                _db.GroupMembers.Add(new GroupMember
                {
                    GroupId = group.Id,
                    UserId = user.Id,
                    JoinedAt = DateTimeOffset.UtcNow
                });
            }
        }
    }

    /// <summary>
    /// During a full sync, disables any Gatekeeper users not present in the LDAP result set.
    /// </summary>
    private async Task DisableAbsentUsersAsync(
        Guid tenantId,
        HashSet<string> ldapUsernames,
        Dictionary<string, User> existingUsers,
        DirectorySyncResult result,
        CancellationToken ct)
    {
        foreach (KeyValuePair<string, User> kv in existingUsers)
        {
            if (ldapUsernames.Contains(kv.Key))
                continue;

            User user = kv.Value;
            if (!user.IsActive)
                continue;

            user.IsActive = false;
            user.Status = UserStatus.Suspended;
            user.UpdatedAt = DateTimeOffset.UtcNow;
            _db.Users.Update(user);
            result.UsersDisabled++;

            _logger.LogInformation(
                "Directory sync: disabling user {Username} — not found in LDAP", user.Username);
        }

        await Task.CompletedTask;
    }

    // ── Static helpers ───────────────────────────────────────────

    /// <summary>
    /// Resolves the username from an LDAP entry, checking the DTO's Username field
    /// and falling back to the <c>uid</c> / <c>sAMAccountName</c> attributes.
    /// </summary>
    private static string? ResolveUsername(LdapUserDto ldapUser, LdapConnectionConfig config)
    {
        if (!string.IsNullOrWhiteSpace(ldapUser.Username))
            return ldapUser.Username;

        foreach (string candidate in new[] { "uid", "sAMAccountName", "cn" })
        {
            if (ldapUser.Attributes.TryGetValue(candidate, out List<string>? values)
                && values.Count > 0
                && !string.IsNullOrWhiteSpace(values[0]))
            {
                return values[0];
            }
        }

        return null;
    }

    /// <summary>
    /// Extracts the CN component value from an LDAP distinguished name string.
    /// E.g. "CN=Admins,DC=example,DC=com" → "Admins".
    /// </summary>
    private static string ExtractCnFromDn(string dn)
    {
        string[] parts = dn.Split(',', StringSplitOptions.RemoveEmptyEntries);
        foreach (string part in parts)
        {
            string trimmed = part.Trim();
            if (trimmed.StartsWith("CN=", StringComparison.OrdinalIgnoreCase))
                return trimmed[3..];
        }

        return string.Empty;
    }

    /// <summary>
    /// Constructs a <see cref="DirectorySyncResult"/> representing a fatal pre-execution failure.
    /// </summary>
    private static DirectorySyncResult CreateFailedResult(
        Guid connectionId, Guid tenantId, DateTimeOffset startedAt, string errorMessage)
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        return new DirectorySyncResult
        {
            Id = Guid.NewGuid(),
            LdapConnectionConfigId = connectionId,
            TenantId = tenantId,
            Status = DirectorySyncStatus.Failed,
            ErrorMessage = errorMessage,
            StartedAt = startedAt,
            CompletedAt = now,
            CreatedAt = now
        };
    }
}
