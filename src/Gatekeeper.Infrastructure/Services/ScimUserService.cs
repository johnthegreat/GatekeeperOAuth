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
/// SCIM 2.0 User provisioning service (RFC 7643/7644).
/// Maps between SCIM User resources and internal <see cref="User"/> models.
/// </summary>
public sealed class ScimUserService : IScimUserService
{
    private readonly GatekeeperDbContext _db;
    private readonly IEventPublisher _eventPublisher;
    private readonly ITenantProvider _tenantProvider;
    private readonly ILogger<ScimUserService> _logger;

    /// <summary>
    /// Initializes a new instance of <see cref="ScimUserService"/>.
    /// </summary>
    public ScimUserService(
        GatekeeperDbContext db,
        IEventPublisher eventPublisher,
        ITenantProvider tenantProvider,
        ILogger<ScimUserService> logger)
    {
        _db = db;
        _eventPublisher = eventPublisher;
        _tenantProvider = tenantProvider;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<ScimUser> CreateAsync(ScimUser scimUser, CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        DateTimeOffset now = DateTimeOffset.UtcNow;

        string? primaryEmail = scimUser.Emails?
            .FirstOrDefault(e => e.Primary == true)?.Value
            ?? scimUser.Emails?.FirstOrDefault()?.Value;

        var user = new User
        {
            Id = Guid.NewGuid(),
            TenantId = tenantId,
            Username = scimUser.UserName ?? string.Empty,
            Email = primaryEmail ?? string.Empty,
            DisplayName = scimUser.DisplayName ?? scimUser.Name?.Formatted,
            Status = (scimUser.Active == false) ? UserStatus.Inactive : UserStatus.Active,
            IsActive = scimUser.Active ?? true,
            Metadata = scimUser.ExternalId is not null
                ? JsonSerializer.Serialize(new { scimExternalId = scimUser.ExternalId })
                : null,
            CreatedAt = now,
            UpdatedAt = now
        };

        _db.Users.Add(user);
        await _db.SaveChangesAsync(ct);

        await _eventPublisher.PublishAsync(new DomainEvent(
            Guid.NewGuid(),
            EventType.ScimUserCreated,
            tenantId,
            ActorType.System,
            null,
            "User",
            user.Id.ToString(),
            now,
            null,
            new Dictionary<string, object>
            {
                ["userName"] = user.Username,
                ["email"] = user.Email
            }), ct);

        _logger.LogInformation("SCIM: Created user {UserId} ({UserName})", user.Id, user.Username);

        return MapToScimUser(user);
    }

    /// <inheritdoc />
    public async Task<ScimUser?> GetByIdAsync(Guid id, CancellationToken ct)
    {
        User? user = await _db.Users.FirstOrDefaultAsync(u => u.Id == id, ct);
        return user is null ? null : MapToScimUser(user);
    }

    /// <inheritdoc />
    public async Task<ScimListResponse<ScimUser>> ListAsync(
        string? filter, int startIndex, int count, CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        IQueryable<User> query = _db.Users.Where(u => u.TenantId == tenantId);

        // Basic SCIM filter support: userName eq "value" and emails.value eq "value"
        if (!string.IsNullOrWhiteSpace(filter))
        {
            (string? attribute, string? value) = ParseEqFilter(filter);
            if (attribute is not null && value is not null)
            {
                query = attribute.ToLowerInvariant() switch
                {
                    "username" => query.Where(u => u.Username == value),
                    "emails.value" => query.Where(u => u.Email == value),
                    "displayname" => query.Where(u => u.DisplayName == value),
                    _ => query
                };
            }
        }

        int totalResults = await query.CountAsync(ct);

        // SCIM startIndex is 1-based
        int skip = Math.Max(0, startIndex - 1);
        List<User> users = await query
            .OrderBy(u => u.Username)
            .Skip(skip)
            .Take(count)
            .ToListAsync(ct);

        return new ScimListResponse<ScimUser>
        {
            TotalResults = totalResults,
            StartIndex = startIndex,
            ItemsPerPage = users.Count,
            Resources = users.Select(MapToScimUser).ToList()
        };
    }

    /// <inheritdoc />
    public async Task<ScimUser> ReplaceAsync(Guid id, ScimUser scimUser, CancellationToken ct)
    {
        User user = await _db.Users.FirstOrDefaultAsync(u => u.Id == id, ct)
            ?? throw new KeyNotFoundException($"User {id} not found.");

        DateTimeOffset now = DateTimeOffset.UtcNow;

        string? primaryEmail = scimUser.Emails?
            .FirstOrDefault(e => e.Primary == true)?.Value
            ?? scimUser.Emails?.FirstOrDefault()?.Value;

        user.Username = scimUser.UserName ?? user.Username;
        user.Email = primaryEmail ?? user.Email;
        user.DisplayName = scimUser.DisplayName ?? scimUser.Name?.Formatted;
        user.IsActive = scimUser.Active ?? true;
        user.Status = (scimUser.Active == false) ? UserStatus.Inactive : UserStatus.Active;
        user.UpdatedAt = now;

        if (scimUser.ExternalId is not null)
        {
            user.Metadata = JsonSerializer.Serialize(new { scimExternalId = scimUser.ExternalId });
        }

        await _db.SaveChangesAsync(ct);

        await _eventPublisher.PublishAsync(new DomainEvent(
            Guid.NewGuid(),
            EventType.ScimUserUpdated,
            user.TenantId,
            ActorType.System,
            null,
            "User",
            user.Id.ToString(),
            now,
            null,
            new Dictionary<string, object>
            {
                ["userName"] = user.Username,
                ["action"] = "replaced"
            }), ct);

        _logger.LogInformation("SCIM: Replaced user {UserId}", user.Id);

        return MapToScimUser(user);
    }

    /// <inheritdoc />
    public async Task<ScimUser> PatchAsync(Guid id, ScimPatchRequest patch, CancellationToken ct)
    {
        User user = await _db.Users.FirstOrDefaultAsync(u => u.Id == id, ct)
            ?? throw new KeyNotFoundException($"User {id} not found.");

        DateTimeOffset now = DateTimeOffset.UtcNow;

        foreach (ScimPatchOperation op in patch.Operations)
        {
            ApplyPatchOperation(user, op);
        }

        user.UpdatedAt = now;
        await _db.SaveChangesAsync(ct);

        await _eventPublisher.PublishAsync(new DomainEvent(
            Guid.NewGuid(),
            EventType.ScimUserUpdated,
            user.TenantId,
            ActorType.System,
            null,
            "User",
            user.Id.ToString(),
            now,
            null,
            new Dictionary<string, object>
            {
                ["userName"] = user.Username,
                ["action"] = "patched",
                ["operationCount"] = patch.Operations.Count
            }), ct);

        _logger.LogInformation("SCIM: Patched user {UserId} with {OpCount} operations",
            user.Id, patch.Operations.Count);

        return MapToScimUser(user);
    }

    /// <inheritdoc />
    public async Task DeleteAsync(Guid id, CancellationToken ct)
    {
        User user = await _db.Users.FirstOrDefaultAsync(u => u.Id == id, ct)
            ?? throw new KeyNotFoundException($"User {id} not found.");

        DateTimeOffset now = DateTimeOffset.UtcNow;
        Guid tenantId = user.TenantId;
        string username = user.Username;

        _db.Users.Remove(user);
        await _db.SaveChangesAsync(ct);

        await _eventPublisher.PublishAsync(new DomainEvent(
            Guid.NewGuid(),
            EventType.ScimUserDeleted,
            tenantId,
            ActorType.System,
            null,
            "User",
            id.ToString(),
            now,
            null,
            new Dictionary<string, object>
            {
                ["userName"] = username
            }), ct);

        _logger.LogInformation("SCIM: Deleted user {UserId} ({UserName})", id, username);
    }

    // ── Private helpers ──────────────────────────────────────────

    /// <summary>
    /// Maps an internal <see cref="User"/> to a SCIM User representation.
    /// </summary>
    private static ScimUser MapToScimUser(User user)
    {
        string? externalId = null;
        if (user.Metadata is not null)
        {
            try
            {
                using JsonDocument doc = JsonDocument.Parse(user.Metadata);
                if (doc.RootElement.TryGetProperty("scimExternalId", out JsonElement elem))
                {
                    externalId = elem.GetString();
                }
            }
            catch (JsonException)
            {
                // Metadata is not valid JSON or doesn't have the expected shape; ignore.
            }
        }

        return new ScimUser
        {
            Id = user.Id.ToString(),
            ExternalId = externalId,
            UserName = user.Username,
            DisplayName = user.DisplayName,
            Name = user.DisplayName is not null ? new ScimName { Formatted = user.DisplayName } : null,
            Emails = string.IsNullOrEmpty(user.Email)
                ? []
                : [new ScimEmail { Value = user.Email, Type = "work", Primary = true }],
            Active = user.IsActive,
            Meta = new ScimMeta
            {
                ResourceType = "User",
                Created = user.CreatedAt,
                LastModified = user.UpdatedAt,
                Location = $"/scim/v2/Users/{user.Id}",
                Version = $"W/\"{user.UpdatedAt.ToUnixTimeSeconds()}\""
            }
        };
    }

    /// <summary>
    /// Applies a single SCIM patch operation to a user.
    /// Supports "add", "replace", and "remove" on userName, displayName, emails, and active.
    /// </summary>
    private static void ApplyPatchOperation(User user, ScimPatchOperation op)
    {
        string operation = op.Op.ToLowerInvariant();
        string? path = op.Path?.ToLowerInvariant();

        switch (operation)
        {
            case "add":
            case "replace":
                ApplyAddOrReplace(user, path, op.Value);
                break;

            case "remove":
                ApplyRemove(user, path);
                break;
        }
    }

    /// <summary>
    /// Applies an "add" or "replace" patch operation.
    /// </summary>
    private static void ApplyAddOrReplace(User user, string? path, object? value)
    {
        if (value is null) return;

        string stringValue = value is JsonElement jsonElement
            ? jsonElement.ValueKind == JsonValueKind.String
                ? jsonElement.GetString() ?? string.Empty
                : jsonElement.GetRawText()
            : value.ToString() ?? string.Empty;

        switch (path)
        {
            case "username":
                user.Username = stringValue;
                break;

            case "displayname":
                user.DisplayName = stringValue;
                break;

            case "active":
                bool active = value is JsonElement je
                    ? je.ValueKind == JsonValueKind.True
                    : bool.TryParse(stringValue, out bool parsed) && parsed;
                user.IsActive = active;
                user.Status = active ? UserStatus.Active : UserStatus.Inactive;
                break;

            case "emails":
                // Value might be a JSON array of email objects
                if (value is JsonElement emailsElement && emailsElement.ValueKind == JsonValueKind.Array)
                {
                    foreach (JsonElement emailEl in emailsElement.EnumerateArray())
                    {
                        if (emailEl.TryGetProperty("value", out JsonElement emailValue))
                        {
                            user.Email = emailValue.GetString() ?? user.Email;
                            break; // Take the first
                        }
                    }
                }
                break;

            case "name.formatted":
                user.DisplayName = stringValue;
                break;

            case null:
                // No path means the value is an object with attributes to set
                if (value is JsonElement objElement && objElement.ValueKind == JsonValueKind.Object)
                {
                    if (objElement.TryGetProperty("userName", out JsonElement un))
                        user.Username = un.GetString() ?? user.Username;
                    if (objElement.TryGetProperty("displayName", out JsonElement dn))
                        user.DisplayName = dn.GetString();
                    if (objElement.TryGetProperty("active", out JsonElement act))
                    {
                        bool isActive = act.ValueKind == JsonValueKind.True;
                        user.IsActive = isActive;
                        user.Status = isActive ? UserStatus.Active : UserStatus.Inactive;
                    }
                }
                break;
        }
    }

    /// <summary>
    /// Applies a "remove" patch operation.
    /// </summary>
    private static void ApplyRemove(User user, string? path)
    {
        switch (path)
        {
            case "displayname":
                user.DisplayName = null;
                break;

            case "emails":
                user.Email = string.Empty;
                break;
        }
    }

    /// <summary>
    /// Parses a basic SCIM filter expression of the form: attribute eq "value".
    /// Returns (attribute, value) or (null, null) if the filter cannot be parsed.
    /// </summary>
    private static (string? Attribute, string? Value) ParseEqFilter(string filter)
    {
        // Expected format: attribute eq "value"
        int eqIndex = filter.IndexOf(" eq ", StringComparison.OrdinalIgnoreCase);
        if (eqIndex < 0) return (null, null);

        string attribute = filter[..eqIndex].Trim();
        string rawValue = filter[(eqIndex + 4)..].Trim();

        // Remove surrounding quotes
        if (rawValue.StartsWith('"') && rawValue.EndsWith('"') && rawValue.Length >= 2)
        {
            rawValue = rawValue[1..^1];
        }

        return (attribute, rawValue);
    }
}
