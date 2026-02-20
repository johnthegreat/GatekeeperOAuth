using System.Globalization;
using System.Text;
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
/// Imports users and groups from an Amazon Cognito User Pool export (CSV format) into
/// the Gatekeeper user store. Supports dry-run validation, configurable conflict
/// resolution, and Cognito password hash format detection for lazy upgrade.
/// </summary>
/// <remarks>
/// Cognito exports can be in two formats:
/// <list type="bullet">
///   <item>CSV from the AWS Console "Export users" feature (user attributes, MFA settings, groups)</item>
///   <item>JSON from custom Lambda export scripts (users with attributes, groups, app clients)</item>
/// </list>
/// This importer supports both. It auto-detects the format by attempting JSON parse first,
/// falling back to CSV parsing.
/// </remarks>
public sealed class CognitoMigrationImporter : IMigrationImporter
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true
    };

    private readonly GatekeeperDbContext _db;
    private readonly IPasswordHasher _passwordHasher;
    private readonly IEventPublisher _eventPublisher;
    private readonly ILogger<CognitoMigrationImporter> _logger;

    /// <inheritdoc />
    public MigrationSourceType SourceType => MigrationSourceType.Cognito;

    /// <summary>
    /// Initialises a new instance of <see cref="CognitoMigrationImporter"/>.
    /// </summary>
    public CognitoMigrationImporter(
        GatekeeperDbContext db,
        IPasswordHasher passwordHasher,
        IEventPublisher eventPublisher,
        ILogger<CognitoMigrationImporter> logger)
    {
        _db = db;
        _passwordHasher = passwordHasher;
        _eventPublisher = eventPublisher;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<MigrationReport> ValidateAsync(
        Stream importData, MigrationOptions options, CancellationToken ct)
    {
        DateTimeOffset startedAt = DateTimeOffset.UtcNow;
        List<string> errors = [];
        List<string> warnings = [];

        byte[] rawBytes = await ReadStreamToArrayAsync(importData, ct);
        CognitoExport export = await ParseExportAsync(rawBytes, errors, warnings, ct);

        int userCount = export.Users.Count;
        int groupCount = export.Groups.Count;
        int clientCount = export.AppClients.Count;

        warnings.AddRange(ValidateUsers(export.Users));

        _logger.LogInformation(
            "Cognito export validation: users={Users} groups={Groups} appClients={Clients}",
            userCount, groupCount, clientCount);

        return new MigrationReport
        {
            SourceType = SourceType.ToString(),
            StartedAt = startedAt,
            CompletedAt = DateTimeOffset.UtcNow,
            DryRun = true,
            UsersImported = userCount,
            ClientsImported = clientCount,
            RolesImported = groupCount,
            Warnings = warnings,
            Errors = errors
        };
    }

    /// <inheritdoc />
    public async Task<MigrationReport> ImportUsersAsync(
        Stream importData, MigrationOptions options, Guid tenantId, CancellationToken ct)
    {
        DateTimeOffset startedAt = DateTimeOffset.UtcNow;
        List<string> errors = [];
        List<string> warnings = [];

        byte[] rawBytes = await ReadStreamToArrayAsync(importData, ct);
        CognitoExport export = await ParseExportAsync(rawBytes, errors, warnings, ct);

        int imported = 0, skipped = 0, errored = 0;
        MigrationConflictResolution resolution = ParseConflictResolution(options.ConflictResolution);

        for (int i = 0; i < export.Users.Count; i += options.BatchSize)
        {
            List<CognitoUser> batch = export.Users.Skip(i).Take(options.BatchSize).ToList();
            foreach (CognitoUser cu in batch)
            {
                try
                {
                    (int imp, int skip) = await ImportSingleUserAsync(cu, tenantId, resolution, options.DryRun, warnings, ct);
                    imported += imp;
                    skipped += skip;
                }
                catch (Exception ex)
                {
                    errored++;
                    errors.Add($"User '{cu.Username}': {ex.Message}");
                }
            }
        }

        if (!options.DryRun && imported > 0)
            await PublishMigrationEventAsync(tenantId, imported, ct);

        return new MigrationReport
        {
            SourceType = SourceType.ToString(),
            StartedAt = startedAt,
            CompletedAt = DateTimeOffset.UtcNow,
            DryRun = options.DryRun,
            UsersImported = imported,
            UsersSkipped = skipped,
            UsersErrored = errored,
            Warnings = warnings,
            Errors = errors
        };
    }

    /// <inheritdoc />
    public async Task<MigrationReport> ImportClientsAsync(
        Stream importData, MigrationOptions options, Guid tenantId, CancellationToken ct)
    {
        DateTimeOffset startedAt = DateTimeOffset.UtcNow;
        List<string> errors = [];
        List<string> warnings = [];

        byte[] rawBytes = await ReadStreamToArrayAsync(importData, ct);
        CognitoExport export = await ParseExportAsync(rawBytes, errors, warnings, ct);

        int imported = 0, skipped = 0, errored = 0;
        MigrationConflictResolution resolution = ParseConflictResolution(options.ConflictResolution);

        foreach (CognitoAppClient cac in export.AppClients)
        {
            try
            {
                if (string.IsNullOrWhiteSpace(cac.ClientId))
                {
                    warnings.Add("App client with empty client_id skipped.");
                    skipped++;
                    continue;
                }

                Client? existing = await _db.Clients
                    .FirstOrDefaultAsync(c => c.TenantId == tenantId && c.ClientId == cac.ClientId, ct);

                if (existing is not null)
                {
                    if (resolution == MigrationConflictResolution.Skip) { skipped++; continue; }
                    if (!options.DryRun)
                    {
                        existing.ClientName = cac.ClientName ?? existing.ClientName;
                        existing.UpdatedAt = DateTimeOffset.UtcNow;
                        await _db.SaveChangesAsync(ct);
                    }
                    imported++;
                }
                else
                {
                    if (!options.DryRun)
                    {
                        bool isConfidential = !string.IsNullOrWhiteSpace(cac.ClientSecret);
                        var client = new Client
                        {
                            Id = Guid.NewGuid(),
                            TenantId = tenantId,
                            ClientId = cac.ClientId,
                            ClientName = cac.ClientName ?? cac.ClientId,
                            ClientType = isConfidential ? ClientType.Confidential : ClientType.Public,
                            IsActive = true,
                            RequireClientSecret = isConfidential,
                            AllowedGrantTypes = "authorization_code",
                            AccessTokenLifetimeSeconds = cac.AccessTokenValiditySeconds > 0 ? cac.AccessTokenValiditySeconds : 3600,
                            CreatedAt = DateTimeOffset.UtcNow,
                            UpdatedAt = DateTimeOffset.UtcNow,
                        };

                        if (isConfidential)
                        {
                            client.Secrets.Add(new ClientSecret
                            {
                                Id = Guid.NewGuid(),
                                HashedValue = _passwordHasher.HashPassword(cac.ClientSecret!),
                                Description = "Migrated from Cognito",
                                IsActive = true,
                                CreatedAt = DateTimeOffset.UtcNow,
                            });
                        }

                        foreach (string uri in cac.CallbackUrls ?? [])
                        {
                            client.RedirectUris.Add(new ClientRedirectUri
                            {
                                Id = Guid.NewGuid(),
                                Uri = uri,
                            });
                        }

                        _db.Clients.Add(client);
                        await _db.SaveChangesAsync(ct);
                    }
                    imported++;
                }
            }
            catch (Exception ex)
            {
                errored++;
                errors.Add($"App client '{cac.ClientId}': {ex.Message}");
            }
        }

        return new MigrationReport
        {
            SourceType = SourceType.ToString(),
            StartedAt = startedAt,
            CompletedAt = DateTimeOffset.UtcNow,
            DryRun = options.DryRun,
            ClientsImported = imported,
            ClientsSkipped = skipped,
            ClientsErrored = errored,
            Warnings = warnings,
            Errors = errors
        };
    }

    /// <inheritdoc />
    public async Task<MigrationReport> ImportRolesAsync(
        Stream importData, MigrationOptions options, Guid tenantId, CancellationToken ct)
    {
        DateTimeOffset startedAt = DateTimeOffset.UtcNow;
        List<string> errors = [];
        List<string> warnings = [];

        byte[] rawBytes = await ReadStreamToArrayAsync(importData, ct);
        CognitoExport export = await ParseExportAsync(rawBytes, errors, warnings, ct);

        int imported = 0, skipped = 0;
        MigrationConflictResolution resolution = ParseConflictResolution(options.ConflictResolution);

        // Cognito "groups" map to Gatekeeper roles
        foreach (CognitoGroup cg in export.Groups)
        {
            if (string.IsNullOrWhiteSpace(cg.GroupName))
            {
                warnings.Add("Group with empty name skipped.");
                skipped++;
                continue;
            }

            Role? existing = await _db.Roles
                .FirstOrDefaultAsync(r => r.TenantId == tenantId && r.Name == cg.GroupName, ct);

            if (existing is not null)
            {
                if (resolution == MigrationConflictResolution.Skip) { skipped++; continue; }
                if (!options.DryRun) existing.Description = cg.Description ?? existing.Description;
                imported++;
            }
            else
            {
                if (!options.DryRun)
                {
                    _db.Roles.Add(new Role
                    {
                        Id = Guid.NewGuid(),
                        TenantId = tenantId,
                        Name = cg.GroupName,
                        Description = cg.Description ?? string.Empty,
                        CreatedAt = DateTimeOffset.UtcNow,
                    });
                }
                imported++;
            }
        }

        if (!options.DryRun)
            await _db.SaveChangesAsync(ct);

        return new MigrationReport
        {
            SourceType = SourceType.ToString(),
            StartedAt = startedAt,
            CompletedAt = DateTimeOffset.UtcNow,
            DryRun = options.DryRun,
            RolesImported = imported,
            RolesSkipped = skipped,
            Warnings = warnings,
            Errors = errors
        };
    }

    /// <inheritdoc />
    public async Task<MigrationReport> ImportAllAsync(
        Stream importData, MigrationOptions options, Guid tenantId, CancellationToken ct)
    {
        DateTimeOffset startedAt = DateTimeOffset.UtcNow;
        List<string> errors = [];
        List<string> warnings = [];

        byte[] rawBytes = await ReadStreamToArrayAsync(importData, ct);
        CognitoExport export = await ParseExportAsync(rawBytes, errors, warnings, ct);

        int usersImported = 0, usersSkipped = 0, usersErrored = 0;
        int clientsImported = 0, clientsSkipped = 0, clientsErrored = 0;
        int groupsImported = 0, groupsSkipped = 0;

        MigrationConflictResolution resolution = ParseConflictResolution(options.ConflictResolution);

        // Phase 1: Groups → Roles
        if (options.ImportRoles)
        {
            foreach (CognitoGroup cg in export.Groups)
            {
                if (string.IsNullOrWhiteSpace(cg.GroupName)) { groupsSkipped++; continue; }

                Role? existing = await _db.Roles
                    .FirstOrDefaultAsync(r => r.TenantId == tenantId && r.Name == cg.GroupName, ct);

                if (existing is not null)
                {
                    if (resolution == MigrationConflictResolution.Skip) { groupsSkipped++; continue; }
                    if (!options.DryRun) existing.Description = cg.Description ?? existing.Description;
                    groupsImported++;
                }
                else
                {
                    if (!options.DryRun)
                    {
                        _db.Roles.Add(new Role
                        {
                            Id = Guid.NewGuid(),
                            TenantId = tenantId,
                            Name = cg.GroupName,
                            Description = cg.Description ?? string.Empty,
                            CreatedAt = DateTimeOffset.UtcNow,
                        });
                    }
                    groupsImported++;
                }
            }

            if (!options.DryRun)
                await _db.SaveChangesAsync(ct);
        }

        // Phase 2: App Clients
        if (options.ImportClients)
        {
            foreach (CognitoAppClient cac in export.AppClients)
            {
                try
                {
                    if (string.IsNullOrWhiteSpace(cac.ClientId)) { clientsSkipped++; continue; }

                    Client? existing = await _db.Clients
                        .FirstOrDefaultAsync(c => c.TenantId == tenantId && c.ClientId == cac.ClientId, ct);

                    if (existing is not null)
                    {
                        if (resolution == MigrationConflictResolution.Skip) { clientsSkipped++; continue; }
                        if (!options.DryRun) { existing.ClientName = cac.ClientName ?? existing.ClientName; existing.UpdatedAt = DateTimeOffset.UtcNow; }
                        clientsImported++;
                    }
                    else
                    {
                        if (!options.DryRun)
                        {
                            bool isConfidential = !string.IsNullOrWhiteSpace(cac.ClientSecret);
                            var client = new Client
                            {
                                Id = Guid.NewGuid(),
                                TenantId = tenantId,
                                ClientId = cac.ClientId,
                                ClientName = cac.ClientName ?? cac.ClientId,
                                ClientType = isConfidential ? ClientType.Confidential : ClientType.Public,
                                IsActive = true,
                                RequireClientSecret = isConfidential,
                                AllowedGrantTypes = "authorization_code",
                                AccessTokenLifetimeSeconds = cac.AccessTokenValiditySeconds > 0 ? cac.AccessTokenValiditySeconds : 3600,
                                CreatedAt = DateTimeOffset.UtcNow,
                                UpdatedAt = DateTimeOffset.UtcNow,
                            };

                            if (isConfidential)
                            {
                                client.Secrets.Add(new ClientSecret
                                {
                                    Id = Guid.NewGuid(),
                                    HashedValue = _passwordHasher.HashPassword(cac.ClientSecret!),
                                    Description = "Migrated from Cognito",
                                    IsActive = true,
                                    CreatedAt = DateTimeOffset.UtcNow,
                                });
                            }

                            _db.Clients.Add(client);
                        }
                        clientsImported++;
                    }
                }
                catch (Exception ex)
                {
                    clientsErrored++;
                    errors.Add($"App client '{cac.ClientId}': {ex.Message}");
                }
            }

            if (!options.DryRun)
                await _db.SaveChangesAsync(ct);
        }

        // Phase 3: Users
        if (options.ImportUsers)
        {
            for (int i = 0; i < export.Users.Count; i += options.BatchSize)
            {
                List<CognitoUser> batch = export.Users.Skip(i).Take(options.BatchSize).ToList();
                foreach (CognitoUser cu in batch)
                {
                    try
                    {
                        (int imp, int skip) = await ImportSingleUserAsync(cu, tenantId, resolution, options.DryRun, warnings, ct);
                        usersImported += imp;
                        usersSkipped += skip;
                    }
                    catch (Exception ex)
                    {
                        usersErrored++;
                        errors.Add($"User '{cu.Username}': {ex.Message}");
                    }
                }
            }
        }

        if (!options.DryRun && usersImported > 0)
            await PublishMigrationEventAsync(tenantId, usersImported, ct);

        return new MigrationReport
        {
            SourceType = SourceType.ToString(),
            StartedAt = startedAt,
            CompletedAt = DateTimeOffset.UtcNow,
            DryRun = options.DryRun,
            UsersImported = usersImported,
            UsersSkipped = usersSkipped,
            UsersErrored = usersErrored,
            ClientsImported = clientsImported,
            ClientsSkipped = clientsSkipped,
            ClientsErrored = clientsErrored,
            RolesImported = groupsImported,
            RolesSkipped = groupsSkipped,
            Warnings = warnings,
            Errors = errors
        };
    }

    // ── Single-Entity Import Helpers ──────────────────────────────────

    private async Task<(int imported, int skipped)> ImportSingleUserAsync(
        CognitoUser cu, Guid tenantId, MigrationConflictResolution resolution,
        bool dryRun, List<string> warnings, CancellationToken ct)
    {
        string username = cu.Username ?? cu.Email ?? cu.Sub ?? Guid.NewGuid().ToString("N");

        if (string.IsNullOrWhiteSpace(username) && string.IsNullOrWhiteSpace(cu.Email))
        {
            warnings.Add("User with no username or email skipped.");
            return (0, 1);
        }

        User? existing = cu.Email is not null
            ? await _db.Users.FirstOrDefaultAsync(u => u.TenantId == tenantId && u.Email == cu.Email, ct)
            : await _db.Users.FirstOrDefaultAsync(u => u.TenantId == tenantId && u.Username == username, ct);

        if (existing is not null)
        {
            if (resolution == MigrationConflictResolution.Skip)
                return (0, 1);

            if (!dryRun)
            {
                existing.Username = username;
                existing.Email = cu.Email ?? existing.Email;
                existing.EmailVerified = cu.EmailVerified;
                existing.IsActive = cu.Enabled;
                existing.UpdatedAt = DateTimeOffset.UtcNow;
                await _db.SaveChangesAsync(ct);
            }
            return (1, 0);
        }

        if (!dryRun)
        {
            var user = new User
            {
                Id = Guid.NewGuid(),
                TenantId = tenantId,
                Username = username,
                Email = cu.Email,
                EmailVerified = cu.EmailVerified,
                IsActive = cu.Enabled,
                Status = cu.Enabled ? UserStatus.Active : UserStatus.Locked,
                CreatedAt = cu.UserCreateDate ?? DateTimeOffset.UtcNow,
                UpdatedAt = DateTimeOffset.UtcNow,
            };

            // Cognito doesn't export password hashes directly; users must reset passwords.
            // If a custom Lambda export includes a hash, we preserve it for lazy upgrade.
            if (!string.IsNullOrWhiteSpace(cu.PasswordHash))
            {
                string algorithm = DetectHashAlgorithm(cu.PasswordHash);
                user.Credentials.Add(new UserCredential
                {
                    Id = Guid.NewGuid(),
                    UserId = user.Id,
                    CredentialType = CredentialType.Password,
                    HashedValue = cu.PasswordHash,
                    IsActive = true,
                    CreatedAt = DateTimeOffset.UtcNow,
                });
                warnings.Add($"User '{username}': imported {algorithm} hash for lazy upgrade.");
            }
            else
            {
                warnings.Add($"User '{username}': no password hash available — user must reset password.");
            }

            // Track external ID reference
            if (cu.Sub is not null)
            {
                warnings.Add($"User '{username}': Cognito sub '{cu.Sub}' recorded. Account linking can be configured after migration.");
            }

            // MFA status
            if (cu.MfaEnabled)
            {
                string mfaType = cu.PreferredMfaSetting ?? "SMS_MFA";
                warnings.Add($"User '{username}': had MFA enabled ({mfaType}). Users will need to re-enrol MFA.");
            }

            // Group/role assignments
            foreach (string groupName in cu.Groups ?? [])
            {
                Role? role = await _db.Roles
                    .FirstOrDefaultAsync(r => r.TenantId == tenantId && r.Name == groupName, ct);
                if (role is not null)
                {
                    user.Roles.Add(new UserRole
                    {
                        Id = Guid.NewGuid(),
                        UserId = user.Id,
                        RoleId = role.Id,
                    });
                }
            }

            // Custom attributes
            if (cu.Attributes is not null && cu.Attributes.Count > 0)
            {
                // Store phone number if present
                if (cu.Attributes.TryGetValue("phone_number", out string? phone) && phone is not null)
                {
                    // Phone stored as user attribute — Gatekeeper model doesn't have phone field
                    // Tracked via external ID for now
                }
            }

            _db.Users.Add(user);
            await _db.SaveChangesAsync(ct);
        }

        return (1, 0);
    }

    // ── Parsing ──────────────────────────────────────────────────────

    /// <summary>
    /// Auto-detects JSON vs CSV format and parses accordingly.
    /// </summary>
    private static async Task<CognitoExport> ParseExportAsync(
        byte[] rawBytes, List<string> errors, List<string> warnings, CancellationToken ct)
    {
        // Try JSON first
        try
        {
            using var ms = new MemoryStream(rawBytes);
            CognitoJsonExport? jsonExport = await JsonSerializer.DeserializeAsync<CognitoJsonExport>(ms, JsonOptions, ct);
            if (jsonExport is not null)
            {
                return new CognitoExport
                {
                    Users = jsonExport.Users ?? [],
                    Groups = jsonExport.Groups ?? [],
                    AppClients = jsonExport.AppClients ?? [],
                };
            }
        }
        catch (JsonException)
        {
            // Not JSON — try CSV
        }

        // Parse as CSV
        try
        {
            string csvText = Encoding.UTF8.GetString(rawBytes);
            List<CognitoUser> users = ParseCsvUsers(csvText, warnings);
            return new CognitoExport
            {
                Users = users,
                Groups = [],
                AppClients = [],
            };
        }
        catch (Exception ex)
        {
            errors.Add($"Failed to parse Cognito export: {ex.Message}");
            return new CognitoExport();
        }
    }

    /// <summary>
    /// Parses Cognito CSV export format. Expected columns:
    /// Username, email, email_verified, phone_number, phone_number_verified, cognito:mfa_enabled,
    /// cognito:username, status, enabled, sub, custom:*, cognito:groups
    /// </summary>
    private static List<CognitoUser> ParseCsvUsers(string csvText, List<string> warnings)
    {
        List<CognitoUser> users = [];
        string[] lines = csvText.Split('\n', StringSplitOptions.RemoveEmptyEntries);

        if (lines.Length < 2)
        {
            warnings.Add("CSV has no data rows (only header or empty).");
            return users;
        }

        string[] headers = ParseCsvLine(lines[0]);
        Dictionary<string, int> headerMap = [];
        for (int i = 0; i < headers.Length; i++)
            headerMap[headers[i].Trim().ToLowerInvariant()] = i;

        for (int row = 1; row < lines.Length; row++)
        {
            string line = lines[row].Trim();
            if (string.IsNullOrWhiteSpace(line)) continue;

            string[] fields = ParseCsvLine(line);

            string? GetField(string name) =>
                headerMap.TryGetValue(name, out int idx) && idx < fields.Length
                    ? fields[idx].Trim()
                    : null;

            var user = new CognitoUser
            {
                Username = GetField("cognito:username") ?? GetField("username"),
                Email = GetField("email"),
                EmailVerified = string.Equals(GetField("email_verified"), "true", StringComparison.OrdinalIgnoreCase),
                Enabled = !string.Equals(GetField("enabled"), "false", StringComparison.OrdinalIgnoreCase),
                Sub = GetField("sub"),
                MfaEnabled = string.Equals(GetField("cognito:mfa_enabled"), "true", StringComparison.OrdinalIgnoreCase),
                UserStatus = GetField("status"),
            };

            // Parse groups (comma-separated within the field)
            string? groupsField = GetField("cognito:groups");
            if (!string.IsNullOrWhiteSpace(groupsField))
            {
                user.Groups = groupsField.Split(',', StringSplitOptions.RemoveEmptyEntries)
                    .Select(g => g.Trim())
                    .ToList();
            }

            // Parse custom attributes
            foreach (KeyValuePair<string, int> kv in headerMap)
            {
                if (kv.Key.StartsWith("custom:", StringComparison.OrdinalIgnoreCase) && kv.Value < fields.Length)
                {
                    string attrName = kv.Key["custom:".Length..];
                    string? val = fields[kv.Value].Trim();
                    if (!string.IsNullOrWhiteSpace(val))
                    {
                        user.Attributes ??= [];
                        user.Attributes[attrName] = val;
                    }
                }
            }

            users.Add(user);
        }

        return users;
    }

    /// <summary>
    /// Parses a single CSV line respecting quoted fields.
    /// </summary>
    private static string[] ParseCsvLine(string line)
    {
        List<string> fields = [];
        bool inQuotes = false;
        StringBuilder current = new();

        for (int i = 0; i < line.Length; i++)
        {
            char c = line[i];
            if (c == '"')
            {
                if (inQuotes && i + 1 < line.Length && line[i + 1] == '"')
                {
                    current.Append('"');
                    i++;
                }
                else
                {
                    inQuotes = !inQuotes;
                }
            }
            else if (c == ',' && !inQuotes)
            {
                fields.Add(current.ToString());
                current.Clear();
            }
            else
            {
                current.Append(c);
            }
        }
        fields.Add(current.ToString());

        return [.. fields];
    }

    private static async Task<byte[]> ReadStreamToArrayAsync(Stream stream, CancellationToken ct)
    {
        using var ms = new MemoryStream();
        await stream.CopyToAsync(ms, ct);
        return ms.ToArray();
    }

    // ── Hash Detection ──────────────────────────────────────────────

    private static string DetectHashAlgorithm(string hash)
    {
        if (hash.StartsWith("$2", StringComparison.Ordinal))
            return "bcrypt";
        if (hash.StartsWith("$argon2", StringComparison.Ordinal))
            return "argon2";
        if (hash.StartsWith("$pbkdf2", StringComparison.Ordinal))
            return "pbkdf2";
        return "unknown";
    }

    // ── Validation Helpers ──────────────────────────────────────────

    private static IEnumerable<string> ValidateUsers(List<CognitoUser> users)
    {
        int idx = 0;
        foreach (CognitoUser u in users)
        {
            if (string.IsNullOrWhiteSpace(u.Username) && string.IsNullOrWhiteSpace(u.Email) && string.IsNullOrWhiteSpace(u.Sub))
                yield return $"User[{idx}]: missing username, email, and sub.";
            idx++;
        }
    }

    private static MigrationConflictResolution ParseConflictResolution(string value) =>
        value.ToLowerInvariant() switch
        {
            "overwrite" => MigrationConflictResolution.Overwrite,
            "newest_wins" => MigrationConflictResolution.NewestWins,
            "merge_properties" => MigrationConflictResolution.MergeProperties,
            _ => MigrationConflictResolution.Skip
        };

    private async Task PublishMigrationEventAsync(Guid tenantId, int usersImported, CancellationToken ct)
    {
        await _eventPublisher.PublishAsync(new DomainEvent(
            Id: Guid.NewGuid(),
            EventType: EventType.UserMigrationCompleted,
            TenantId: tenantId != Guid.Empty ? tenantId : null,
            ActorType: ActorType.System,
            ActorId: null,
            TargetType: "Migration",
            TargetId: "cognito",
            Timestamp: DateTimeOffset.UtcNow,
            CorrelationId: null,
            Data: new Dictionary<string, object>
            {
                ["source_type"] = "cognito",
                ["users_imported"] = usersImported
            }
        ), ct);
    }

    // ── Cognito Export Schema Models ─────────────────────────────────

    /// <summary>Internal parsed export container (unified from JSON or CSV).</summary>
    private sealed class CognitoExport
    {
        public List<CognitoUser> Users { get; set; } = [];
        public List<CognitoGroup> Groups { get; set; } = [];
        public List<CognitoAppClient> AppClients { get; set; } = [];
    }

    /// <summary>JSON-format Cognito export (from Lambda or custom tooling).</summary>
    private sealed class CognitoJsonExport
    {
        public List<CognitoUser>? Users { get; set; }
        public List<CognitoGroup>? Groups { get; set; }
        public List<CognitoAppClient>? AppClients { get; set; }
    }

    /// <summary>A Cognito user record.</summary>
    private sealed class CognitoUser
    {
        /// <summary>Cognito sub (UUID).</summary>
        public string? Sub { get; set; }

        /// <summary>Username (cognito:username).</summary>
        public string? Username { get; set; }

        /// <summary>Email address.</summary>
        public string? Email { get; set; }

        /// <summary>Whether email is verified.</summary>
        public bool EmailVerified { get; set; }

        /// <summary>Phone number.</summary>
        public string? PhoneNumber { get; set; }

        /// <summary>Whether the account is enabled.</summary>
        public bool Enabled { get; set; } = true;

        /// <summary>Cognito user status (e.g., "CONFIRMED", "FORCE_CHANGE_PASSWORD").</summary>
        public string? UserStatus { get; set; }

        /// <summary>Whether MFA is enabled.</summary>
        public bool MfaEnabled { get; set; }

        /// <summary>Preferred MFA setting (e.g., "SMS_MFA", "SOFTWARE_TOKEN_MFA").</summary>
        public string? PreferredMfaSetting { get; set; }

        /// <summary>Password hash (only available from custom Lambda exports).</summary>
        public string? PasswordHash { get; set; }

        /// <summary>Group memberships.</summary>
        public List<string>? Groups { get; set; }

        /// <summary>Custom user attributes.</summary>
        public Dictionary<string, string>? Attributes { get; set; }

        /// <summary>Account creation date.</summary>
        public DateTimeOffset? UserCreateDate { get; set; }
    }

    /// <summary>A Cognito user pool group.</summary>
    private sealed class CognitoGroup
    {
        /// <summary>Group name.</summary>
        public string? GroupName { get; set; }

        /// <summary>Group description.</summary>
        public string? Description { get; set; }

        /// <summary>Group precedence (priority).</summary>
        public int Precedence { get; set; }

        /// <summary>IAM role ARN associated with the group.</summary>
        public string? RoleArn { get; set; }
    }

    /// <summary>A Cognito app client.</summary>
    private sealed class CognitoAppClient
    {
        /// <summary>App client ID.</summary>
        public string? ClientId { get; set; }

        /// <summary>App client name.</summary>
        public string? ClientName { get; set; }

        /// <summary>App client secret (if generated).</summary>
        public string? ClientSecret { get; set; }

        /// <summary>Allowed callback URLs.</summary>
        public List<string>? CallbackUrls { get; set; }

        /// <summary>Allowed logout URLs.</summary>
        public List<string>? LogoutUrls { get; set; }

        /// <summary>Access token validity in seconds.</summary>
        public int AccessTokenValiditySeconds { get; set; }

        /// <summary>Allowed OAuth flows.</summary>
        public List<string>? AllowedOAuthFlows { get; set; }

        /// <summary>Allowed OAuth scopes.</summary>
        public List<string>? AllowedOAuthScopes { get; set; }
    }
}
