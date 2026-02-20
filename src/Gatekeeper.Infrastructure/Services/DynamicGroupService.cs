using System.Text.Json;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// Evaluates JSON-based membership rules against user attributes and synchronises
/// <see cref="GroupMember"/> records for dynamic groups.
/// </summary>
/// <remarks>
/// <para>
/// Membership rules are stored as JSON on the <see cref="Group.MembershipRule"/> property.
/// A single-condition rule has the shape:
/// <code>{"attribute":"department","operator":"equals","value":"Engineering"}</code>
/// </para>
/// <para>
/// Supported attributes (resolved in order): user profile scalar fields (email, username,
/// displayName, status, emailVerified) and arbitrary keys inside the user's JSON
/// <see cref="User.Metadata"/> blob.
/// </para>
/// <para>
/// Supported operators: <c>equals</c>, <c>not_equals</c>, <c>contains</c>,
/// <c>starts_with</c>, <c>in</c>.
/// </para>
/// </remarks>
public sealed class DynamicGroupService : IDynamicGroupService
{
    private readonly GatekeeperDbContext _db;
    private readonly IEventPublisher _eventPublisher;
    private readonly ITenantProvider _tenantProvider;
    private readonly ILogger<DynamicGroupService> _logger;

    /// <summary>
    /// Initializes a new instance of <see cref="DynamicGroupService"/>.
    /// </summary>
    public DynamicGroupService(
        GatekeeperDbContext db,
        IEventPublisher eventPublisher,
        ITenantProvider tenantProvider,
        ILogger<DynamicGroupService> logger)
    {
        _db = db;
        _eventPublisher = eventPublisher;
        _tenantProvider = tenantProvider;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<List<Guid>> EvaluateMembershipRuleAsync(Guid groupId, CancellationToken ct)
    {
        Group? group = await _db.Groups.AsNoTracking()
            .FirstOrDefaultAsync(g => g.Id == groupId, ct);

        if (group is null || !group.IsDynamic || string.IsNullOrWhiteSpace(group.MembershipRule))
        {
            _logger.LogDebug(
                "Group {GroupId} is not dynamic or has no membership rule — returning empty set",
                groupId);
            return [];
        }

        MembershipRuleCondition? condition = ParseRule(group.MembershipRule);
        if (condition is null)
        {
            _logger.LogWarning(
                "Group {GroupId} has an unparseable membership rule: {Rule}",
                groupId, group.MembershipRule);
            return [];
        }

        List<User> candidates = await _db.Users.AsNoTracking()
            .Where(u => u.TenantId == group.TenantId && u.IsActive)
            .ToListAsync(ct);

        return candidates
            .Where(u => EvaluateCondition(u, condition))
            .Select(u => u.Id)
            .ToList();
    }

    /// <inheritdoc />
    public async Task<bool> IsUserInDynamicGroupAsync(Guid groupId, Guid userId, CancellationToken ct)
    {
        Group? group = await _db.Groups.AsNoTracking()
            .FirstOrDefaultAsync(g => g.Id == groupId, ct);

        if (group is null || !group.IsDynamic || string.IsNullOrWhiteSpace(group.MembershipRule))
            return false;

        MembershipRuleCondition? condition = ParseRule(group.MembershipRule);
        if (condition is null)
        {
            _logger.LogWarning(
                "Group {GroupId} has an unparseable membership rule: {Rule}",
                groupId, group.MembershipRule);
            return false;
        }

        User? user = await _db.Users.AsNoTracking()
            .FirstOrDefaultAsync(u => u.Id == userId, ct);

        return user is not null && EvaluateCondition(user, condition);
    }

    /// <inheritdoc />
    public async Task SyncDynamicGroupMembersAsync(Guid groupId, CancellationToken ct)
    {
        Group? group = await _db.Groups.AsNoTracking()
            .FirstOrDefaultAsync(g => g.Id == groupId, ct);

        if (group is null || !group.IsDynamic)
        {
            _logger.LogDebug("Skipping sync for group {GroupId} — not dynamic", groupId);
            return;
        }

        Guid tenantId = group.TenantId;
        DateTimeOffset now = DateTimeOffset.UtcNow;

        List<Guid> desiredMemberIds = await EvaluateMembershipRuleAsync(groupId, ct);

        List<GroupMember> currentMembers = await _db.GroupMembers
            .Where(gm => gm.GroupId == groupId)
            .ToListAsync(ct);

        HashSet<Guid> currentMemberUserIds = currentMembers.Select(gm => gm.UserId).ToHashSet();
        HashSet<Guid> desiredMemberUserIds = desiredMemberIds.ToHashSet();

        // Users to add: in desired set but not current.
        List<Guid> toAdd = desiredMemberUserIds.Except(currentMemberUserIds).ToList();

        // Users to remove: in current set but not desired.
        List<GroupMember> toRemove = currentMembers
            .Where(gm => !desiredMemberUserIds.Contains(gm.UserId))
            .ToList();

        if (toAdd.Count == 0 && toRemove.Count == 0)
        {
            _logger.LogDebug(
                "Dynamic group {GroupId} membership is already up to date ({Count} members)",
                groupId, currentMembers.Count);

            await _eventPublisher.PublishAsync(new DomainEvent(
                Guid.NewGuid(),
                EventType.DynamicGroupEvaluated,
                tenantId,
                ActorType.System,
                null,
                "Group",
                groupId.ToString(),
                now,
                null,
                new Dictionary<string, object>
                {
                    ["groupId"] = groupId,
                    ["memberCount"] = currentMembers.Count,
                    ["added"] = 0,
                    ["removed"] = 0
                }), ct);

            return;
        }

        // Add new members.
        foreach (Guid userId in toAdd)
        {
            _db.GroupMembers.Add(new GroupMember
            {
                Id = Guid.NewGuid(),
                GroupId = groupId,
                UserId = userId,
                JoinedAt = now
            });
        }

        // Remove stale members.
        _db.GroupMembers.RemoveRange(toRemove);

        await _db.SaveChangesAsync(ct);

        _logger.LogInformation(
            "Synced dynamic group {GroupId}: +{Added} -{Removed} members",
            groupId, toAdd.Count, toRemove.Count);

        await _eventPublisher.PublishAsync(new DomainEvent(
            Guid.NewGuid(),
            EventType.DynamicGroupMembershipChanged,
            tenantId,
            ActorType.System,
            null,
            "Group",
            groupId.ToString(),
            now,
            null,
            new Dictionary<string, object>
            {
                ["groupId"] = groupId,
                ["added"] = toAdd.Count,
                ["removed"] = toRemove.Count,
                ["addedUserIds"] = toAdd,
                ["removedUserIds"] = toRemove.Select(gm => gm.UserId).ToList()
            }), ct);

        await _eventPublisher.PublishAsync(new DomainEvent(
            Guid.NewGuid(),
            EventType.DynamicGroupEvaluated,
            tenantId,
            ActorType.System,
            null,
            "Group",
            groupId.ToString(),
            now,
            null,
            new Dictionary<string, object>
            {
                ["groupId"] = groupId,
                ["memberCount"] = currentMembers.Count - toRemove.Count + toAdd.Count,
                ["added"] = toAdd.Count,
                ["removed"] = toRemove.Count
            }), ct);
    }

    // ── Rule parsing ──────────────────────────────────────────────────

    /// <summary>
    /// Parses a JSON membership rule string into a <see cref="MembershipRuleCondition"/>.
    /// Returns <c>null</c> when the JSON is malformed or missing required fields.
    /// </summary>
    private MembershipRuleCondition? ParseRule(string ruleJson)
    {
        try
        {
            using JsonDocument doc = JsonDocument.Parse(ruleJson);
            JsonElement root = doc.RootElement;

            if (!root.TryGetProperty("attribute", out JsonElement attributeEl) ||
                !root.TryGetProperty("operator", out JsonElement operatorEl) ||
                !root.TryGetProperty("value", out JsonElement valueEl))
            {
                return null;
            }

            string? attribute = attributeEl.GetString();
            string? @operator = operatorEl.GetString();

            if (string.IsNullOrWhiteSpace(attribute) || string.IsNullOrWhiteSpace(@operator))
                return null;

            // "value" may be a string or an array of strings (for the "in" operator).
            List<string> values = [];
            if (valueEl.ValueKind == JsonValueKind.Array)
            {
                foreach (JsonElement item in valueEl.EnumerateArray())
                {
                    string? s = item.GetString();
                    if (s is not null) values.Add(s);
                }
            }
            else
            {
                string? s = valueEl.GetString();
                if (s is not null) values.Add(s);
            }

            return new MembershipRuleCondition(attribute, @operator.ToLowerInvariant(), values);
        }
        catch (JsonException ex)
        {
            _logger.LogWarning(ex, "Failed to parse membership rule JSON");
            return null;
        }
    }

    // ── Rule evaluation ───────────────────────────────────────────────

    /// <summary>
    /// Evaluates a single <see cref="MembershipRuleCondition"/> against a <see cref="User"/>.
    /// </summary>
    private static bool EvaluateCondition(User user, MembershipRuleCondition condition)
    {
        string? attributeValue = ResolveAttribute(user, condition.Attribute);
        if (attributeValue is null) return false;

        return condition.Operator switch
        {
            "equals"     => string.Equals(attributeValue, condition.Values.FirstOrDefault(), StringComparison.OrdinalIgnoreCase),
            "not_equals" => !string.Equals(attributeValue, condition.Values.FirstOrDefault(), StringComparison.OrdinalIgnoreCase),
            "contains"   => attributeValue.Contains(condition.Values.FirstOrDefault() ?? string.Empty, StringComparison.OrdinalIgnoreCase),
            "starts_with"=> attributeValue.StartsWith(condition.Values.FirstOrDefault() ?? string.Empty, StringComparison.OrdinalIgnoreCase),
            "in"         => condition.Values.Any(v => string.Equals(attributeValue, v, StringComparison.OrdinalIgnoreCase)),
            _            => false
        };
    }

    /// <summary>
    /// Resolves a named attribute from the user model.
    /// First checks known scalar fields, then falls back to keys in the JSON Metadata blob.
    /// </summary>
    private static string? ResolveAttribute(User user, string attribute)
    {
        return attribute.ToLowerInvariant() switch
        {
            "email"          => user.Email,
            "username"       => user.Username,
            "displayname"    => user.DisplayName,
            "status"         => user.Status.ToString(),
            "emailverified"  => user.EmailVerified.ToString().ToLowerInvariant(),
            _                => ResolveMetadataAttribute(user, attribute)
        };
    }

    /// <summary>
    /// Attempts to read <paramref name="attribute"/> from the user's JSON Metadata blob.
    /// Returns <c>null</c> when Metadata is absent or the key is not found.
    /// </summary>
    private static string? ResolveMetadataAttribute(User user, string attribute)
    {
        if (string.IsNullOrWhiteSpace(user.Metadata))
            return null;

        try
        {
            using JsonDocument doc = JsonDocument.Parse(user.Metadata);
            if (doc.RootElement.TryGetProperty(attribute, out JsonElement el))
                return el.GetString();
        }
        catch (JsonException)
        {
            // Malformed metadata — treat as no value.
        }

        return null;
    }

    // ── Inner types ───────────────────────────────────────────────────

    /// <summary>
    /// Parsed representation of a single membership rule condition.
    /// </summary>
    private sealed record MembershipRuleCondition(
        string Attribute,
        string Operator,
        List<string> Values);
}
