using System.Text.Json;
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
/// SCIM 2.0 Group provisioning service (RFC 7643/7644).
/// Maps between SCIM Group resources and internal <see cref="Group"/> models.
/// </summary>
public sealed class ScimGroupService : IScimGroupService
{
    private readonly GatekeeperDbContext _db;
    private readonly IEventPublisher _eventPublisher;
    private readonly ITenantProvider _tenantProvider;
    private readonly ILogger<ScimGroupService> _logger;

    /// <summary>
    /// Initializes a new instance of <see cref="ScimGroupService"/>.
    /// </summary>
    public ScimGroupService(
        GatekeeperDbContext db,
        IEventPublisher eventPublisher,
        ITenantProvider tenantProvider,
        ILogger<ScimGroupService> logger)
    {
        _db = db;
        _eventPublisher = eventPublisher;
        _tenantProvider = tenantProvider;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<ScimGroup> CreateAsync(ScimGroup scimGroup, CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        DateTimeOffset now = DateTimeOffset.UtcNow;

        var group = new Group
        {
            Id = Guid.NewGuid(),
            TenantId = tenantId,
            Name = scimGroup.DisplayName ?? string.Empty,
            DisplayName = scimGroup.DisplayName,
            IsActive = true,
            CreatedAt = now,
            UpdatedAt = now
        };

        _db.Groups.Add(group);
        await _db.SaveChangesAsync(ct);

        // Add members if provided
        if (scimGroup.Members is { Count: > 0 })
        {
            foreach (ScimMember member in scimGroup.Members)
            {
                if (Guid.TryParse(member.Value, out Guid userId))
                {
                    bool userExists = await _db.Users.AnyAsync(u => u.Id == userId, ct);
                    if (userExists)
                    {
                        _db.GroupMembers.Add(new GroupMember
                        {
                            Id = Guid.NewGuid(),
                            GroupId = group.Id,
                            UserId = userId,
                            JoinedAt = now
                        });
                    }
                }
            }
            await _db.SaveChangesAsync(ct);
        }

        // Re-load with members
        Group created = await _db.Groups
            .Include(g => g.Members)
            .ThenInclude(m => m.User)
            .FirstAsync(g => g.Id == group.Id, ct);

        await _eventPublisher.PublishAsync(new DomainEvent(
            Guid.NewGuid(),
            EventType.ScimGroupCreated,
            tenantId,
            ActorType.System,
            null,
            "Group",
            group.Id.ToString(),
            now,
            null,
            new Dictionary<string, object>
            {
                ["displayName"] = group.DisplayName ?? group.Name,
                ["memberCount"] = created.Members.Count
            }), ct);

        _logger.LogInformation("SCIM: Created group {GroupId} ({DisplayName})", group.Id, group.DisplayName);

        return MapToScimGroup(created);
    }

    /// <inheritdoc />
    public async Task<ScimGroup?> GetByIdAsync(Guid id, CancellationToken ct)
    {
        Group? group = await _db.Groups
            .Include(g => g.Members)
            .ThenInclude(m => m.User)
            .FirstOrDefaultAsync(g => g.Id == id, ct);

        return group is null ? null : MapToScimGroup(group);
    }

    /// <inheritdoc />
    public async Task<ScimListResponse<ScimGroup>> ListAsync(
        string? filter, int startIndex, int count, CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        IQueryable<Group> query = _db.Groups
            .Include(g => g.Members)
            .ThenInclude(m => m.User)
            .Where(g => g.TenantId == tenantId);

        // Basic SCIM filter support: displayName eq "value"
        if (!string.IsNullOrWhiteSpace(filter))
        {
            (string? attribute, string? value) = ParseEqFilter(filter);
            if (attribute is not null && value is not null)
            {
                query = attribute.ToLowerInvariant() switch
                {
                    "displayname" => query.Where(g => g.DisplayName == value),
                    "name" => query.Where(g => g.Name == value),
                    _ => query
                };
            }
        }

        int totalResults = await query.CountAsync(ct);

        int skip = Math.Max(0, startIndex - 1);
        List<Group> groups = await query
            .OrderBy(g => g.Name)
            .Skip(skip)
            .Take(count)
            .ToListAsync(ct);

        return new ScimListResponse<ScimGroup>
        {
            TotalResults = totalResults,
            StartIndex = startIndex,
            ItemsPerPage = groups.Count,
            Resources = groups.Select(MapToScimGroup).ToList()
        };
    }

    /// <inheritdoc />
    public async Task<ScimGroup> ReplaceAsync(Guid id, ScimGroup scimGroup, CancellationToken ct)
    {
        Group group = await _db.Groups
            .Include(g => g.Members)
            .FirstOrDefaultAsync(g => g.Id == id, ct)
            ?? throw new KeyNotFoundException($"Group {id} not found.");

        DateTimeOffset now = DateTimeOffset.UtcNow;

        group.Name = scimGroup.DisplayName ?? group.Name;
        group.DisplayName = scimGroup.DisplayName;
        group.UpdatedAt = now;

        // Replace membership entirely
        if (scimGroup.Members is not null)
        {
            // Remove existing members
            _db.GroupMembers.RemoveRange(group.Members);

            // Add new members
            foreach (ScimMember member in scimGroup.Members)
            {
                if (Guid.TryParse(member.Value, out Guid userId))
                {
                    bool userExists = await _db.Users.AnyAsync(u => u.Id == userId, ct);
                    if (userExists)
                    {
                        _db.GroupMembers.Add(new GroupMember
                        {
                            Id = Guid.NewGuid(),
                            GroupId = group.Id,
                            UserId = userId,
                            JoinedAt = now
                        });
                    }
                }
            }
        }

        await _db.SaveChangesAsync(ct);

        // Re-load with members
        Group updated = await _db.Groups
            .Include(g => g.Members)
            .ThenInclude(m => m.User)
            .FirstAsync(g => g.Id == group.Id, ct);

        await _eventPublisher.PublishAsync(new DomainEvent(
            Guid.NewGuid(),
            EventType.ScimGroupUpdated,
            group.TenantId,
            ActorType.System,
            null,
            "Group",
            group.Id.ToString(),
            now,
            null,
            new Dictionary<string, object>
            {
                ["displayName"] = group.DisplayName ?? group.Name,
                ["action"] = "replaced"
            }), ct);

        _logger.LogInformation("SCIM: Replaced group {GroupId}", group.Id);

        return MapToScimGroup(updated);
    }

    /// <inheritdoc />
    public async Task<ScimGroup> PatchAsync(Guid id, ScimPatchRequest patch, CancellationToken ct)
    {
        Group group = await _db.Groups
            .Include(g => g.Members)
            .ThenInclude(m => m.User)
            .FirstOrDefaultAsync(g => g.Id == id, ct)
            ?? throw new KeyNotFoundException($"Group {id} not found.");

        DateTimeOffset now = DateTimeOffset.UtcNow;

        foreach (ScimPatchOperation op in patch.Operations)
        {
            await ApplyPatchOperationAsync(group, op, now, ct);
        }

        group.UpdatedAt = now;
        await _db.SaveChangesAsync(ct);

        // Re-load with members
        Group patched = await _db.Groups
            .Include(g => g.Members)
            .ThenInclude(m => m.User)
            .FirstAsync(g => g.Id == group.Id, ct);

        await _eventPublisher.PublishAsync(new DomainEvent(
            Guid.NewGuid(),
            EventType.ScimGroupUpdated,
            group.TenantId,
            ActorType.System,
            null,
            "Group",
            group.Id.ToString(),
            now,
            null,
            new Dictionary<string, object>
            {
                ["displayName"] = group.DisplayName ?? group.Name,
                ["action"] = "patched",
                ["operationCount"] = patch.Operations.Count
            }), ct);

        _logger.LogInformation("SCIM: Patched group {GroupId} with {OpCount} operations",
            group.Id, patch.Operations.Count);

        return MapToScimGroup(patched);
    }

    /// <inheritdoc />
    public async Task DeleteAsync(Guid id, CancellationToken ct)
    {
        Group group = await _db.Groups
            .Include(g => g.Members)
            .FirstOrDefaultAsync(g => g.Id == id, ct)
            ?? throw new KeyNotFoundException($"Group {id} not found.");

        DateTimeOffset now = DateTimeOffset.UtcNow;
        Guid tenantId = group.TenantId;
        string displayName = group.DisplayName ?? group.Name;

        // Remove members first, then group
        _db.GroupMembers.RemoveRange(group.Members);
        _db.Groups.Remove(group);
        await _db.SaveChangesAsync(ct);

        await _eventPublisher.PublishAsync(new DomainEvent(
            Guid.NewGuid(),
            EventType.ScimGroupDeleted,
            tenantId,
            ActorType.System,
            null,
            "Group",
            id.ToString(),
            now,
            null,
            new Dictionary<string, object>
            {
                ["displayName"] = displayName
            }), ct);

        _logger.LogInformation("SCIM: Deleted group {GroupId} ({DisplayName})", id, displayName);
    }

    // ── Private helpers ──────────────────────────────────────────

    /// <summary>
    /// Maps an internal <see cref="Group"/> to a SCIM Group representation.
    /// </summary>
    private static ScimGroup MapToScimGroup(Group group)
    {
        List<ScimMember> members = group.Members
            .Select(m => new ScimMember
            {
                Value = m.UserId.ToString(),
                Display = m.User?.DisplayName ?? m.User?.Username,
                Type = "User",
                Ref = $"/scim/v2/Users/{m.UserId}"
            })
            .ToList();

        return new ScimGroup
        {
            Id = group.Id.ToString(),
            DisplayName = group.DisplayName ?? group.Name,
            Members = members,
            Meta = new ScimMeta
            {
                ResourceType = "Group",
                Created = group.CreatedAt,
                LastModified = group.UpdatedAt,
                Location = $"/scim/v2/Groups/{group.Id}",
                Version = $"W/\"{group.UpdatedAt.ToUnixTimeSeconds()}\""
            }
        };
    }

    /// <summary>
    /// Applies a single SCIM patch operation to a group.
    /// Supports "add", "replace", and "remove" on displayName and members.
    /// </summary>
    private async Task ApplyPatchOperationAsync(
        Group group, ScimPatchOperation op, DateTimeOffset now, CancellationToken ct)
    {
        string operation = op.Op.ToLowerInvariant();
        string? path = op.Path?.ToLowerInvariant();

        switch (operation)
        {
            case "add":
                await ApplyAddAsync(group, path, op.Value, now, ct);
                break;

            case "replace":
                ApplyReplace(group, path, op.Value);
                break;

            case "remove":
                await ApplyRemoveAsync(group, path, op.Value, ct);
                break;
        }
    }

    /// <summary>
    /// Applies an "add" patch operation (primarily for adding members).
    /// </summary>
    private async Task ApplyAddAsync(
        Group group, string? path, object? value, DateTimeOffset now, CancellationToken ct)
    {
        if (path == "members" && value is not null)
        {
            IEnumerable<string> memberIds = ExtractMemberIds(value);
            foreach (string memberIdStr in memberIds)
            {
                if (Guid.TryParse(memberIdStr, out Guid userId))
                {
                    bool alreadyMember = group.Members.Any(m => m.UserId == userId);
                    if (!alreadyMember)
                    {
                        bool userExists = await _db.Users.AnyAsync(u => u.Id == userId, ct);
                        if (userExists)
                        {
                            var newMember = new GroupMember
                            {
                                Id = Guid.NewGuid(),
                                GroupId = group.Id,
                                UserId = userId,
                                JoinedAt = now
                            };
                            _db.GroupMembers.Add(newMember);
                        }
                    }
                }
            }
        }
        else if (path == "displayname" && value is not null)
        {
            string stringValue = ExtractStringValue(value);
            group.DisplayName = stringValue;
            group.Name = stringValue;
        }
    }

    /// <summary>
    /// Applies a "replace" patch operation.
    /// </summary>
    private static void ApplyReplace(Group group, string? path, object? value)
    {
        if (value is null) return;

        switch (path)
        {
            case "displayname":
                string displayName = ExtractStringValue(value);
                group.DisplayName = displayName;
                group.Name = displayName;
                break;

            case null:
                // No path — value is an object with attributes
                if (value is JsonElement objElement && objElement.ValueKind == JsonValueKind.Object)
                {
                    if (objElement.TryGetProperty("displayName", out JsonElement dn))
                    {
                        string dnValue = dn.GetString() ?? string.Empty;
                        group.DisplayName = dnValue;
                        group.Name = dnValue;
                    }
                }
                break;
        }
    }

    /// <summary>
    /// Applies a "remove" patch operation (primarily for removing members).
    /// </summary>
    private async Task ApplyRemoveAsync(
        Group group, string? path, object? value, CancellationToken ct)
    {
        if (path is not null && path.StartsWith("members[value eq"))
        {
            // Format: members[value eq "userId"]
            string? userId = ExtractFilterValue(path);
            if (userId is not null && Guid.TryParse(userId, out Guid memberUserId))
            {
                GroupMember? existing = group.Members.FirstOrDefault(m => m.UserId == memberUserId);
                if (existing is not null)
                {
                    _db.GroupMembers.Remove(existing);
                    group.Members.Remove(existing);
                }
            }
        }
        else if (path == "members" && value is not null)
        {
            IEnumerable<string> memberIds = ExtractMemberIds(value);
            foreach (string memberIdStr in memberIds)
            {
                if (Guid.TryParse(memberIdStr, out Guid userId))
                {
                    GroupMember? existing = group.Members.FirstOrDefault(m => m.UserId == userId);
                    if (existing is not null)
                    {
                        _db.GroupMembers.Remove(existing);
                        group.Members.Remove(existing);
                    }
                }
            }
        }
    }

    /// <summary>
    /// Extracts member IDs from a SCIM patch value (array of { "value": "id" } objects).
    /// </summary>
    private static IEnumerable<string> ExtractMemberIds(object value)
    {
        if (value is JsonElement jsonElement)
        {
            if (jsonElement.ValueKind == JsonValueKind.Array)
            {
                foreach (JsonElement item in jsonElement.EnumerateArray())
                {
                    if (item.TryGetProperty("value", out JsonElement val))
                    {
                        string? id = val.GetString();
                        if (id is not null) yield return id;
                    }
                }
            }
            else if (jsonElement.ValueKind == JsonValueKind.Object)
            {
                if (jsonElement.TryGetProperty("value", out JsonElement val))
                {
                    string? id = val.GetString();
                    if (id is not null) yield return id;
                }
            }
        }
    }

    /// <summary>
    /// Extracts a string value from a SCIM patch value.
    /// </summary>
    private static string ExtractStringValue(object value)
    {
        if (value is JsonElement jsonElement)
        {
            return jsonElement.ValueKind == JsonValueKind.String
                ? jsonElement.GetString() ?? string.Empty
                : jsonElement.GetRawText();
        }
        return value.ToString() ?? string.Empty;
    }

    /// <summary>
    /// Extracts the value from a SCIM filter expression like: members[value eq "userId"].
    /// </summary>
    private static string? ExtractFilterValue(string path)
    {
        int eqIndex = path.IndexOf("eq", StringComparison.OrdinalIgnoreCase);
        if (eqIndex < 0) return null;

        string rawValue = path[(eqIndex + 2)..].Trim().TrimEnd(']');
        if (rawValue.StartsWith('"') && rawValue.EndsWith('"') && rawValue.Length >= 2)
        {
            rawValue = rawValue[1..^1];
        }
        return rawValue;
    }

    /// <summary>
    /// Parses a basic SCIM filter expression of the form: attribute eq "value".
    /// </summary>
    private static (string? Attribute, string? Value) ParseEqFilter(string filter)
    {
        int eqIndex = filter.IndexOf(" eq ", StringComparison.OrdinalIgnoreCase);
        if (eqIndex < 0) return (null, null);

        string attribute = filter[..eqIndex].Trim();
        string rawValue = filter[(eqIndex + 4)..].Trim();

        if (rawValue.StartsWith('"') && rawValue.EndsWith('"') && rawValue.Length >= 2)
        {
            rawValue = rawValue[1..^1];
        }

        return (attribute, rawValue);
    }
}
