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
/// Imports users, clients, and roles from a Keycloak realm export JSON file into
/// the Gatekeeper user store. Supports dry-run validation, configurable conflict
/// resolution, and Keycloak credential hash detection (bcrypt, pbkdf2-sha256, argon2).
/// </summary>
public sealed class KeycloakMigrationImporter : IMigrationImporter
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true
    };

    private readonly GatekeeperDbContext _db;
    private readonly IPasswordHasher _passwordHasher;
    private readonly IEventPublisher _eventPublisher;
    private readonly ILogger<KeycloakMigrationImporter> _logger;

    /// <inheritdoc />
    public MigrationSourceType SourceType => MigrationSourceType.Keycloak;

    /// <summary>
    /// Initialises a new instance of <see cref="KeycloakMigrationImporter"/>.
    /// </summary>
    public KeycloakMigrationImporter(
        GatekeeperDbContext db,
        IPasswordHasher passwordHasher,
        IEventPublisher eventPublisher,
        ILogger<KeycloakMigrationImporter> logger)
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

        KeycloakRealmExport? realm = await TryParseRealmExportAsync(importData, errors, ct);
        if (realm is null)
        {
            return BuildReport(
                startedAt, dryRun: true,
                errors: errors, warnings: warnings);
        }

        // Validate structure.
        if (string.IsNullOrWhiteSpace(realm.Realm))
            errors.Add("Missing required field: 'realm'.");

        int userCount = realm.Users?.Count ?? 0;
        int clientCount = realm.Clients?.Count ?? 0;
        int roleCount = realm.Roles?.Realm?.Count ?? 0;
        int groupCount = CountGroupsRecursive(realm.Groups ?? []);
        int idpCount = realm.IdentityProviders?.Count ?? 0;

        warnings.AddRange(ValidateUsers(realm.Users ?? []));
        warnings.AddRange(ValidateClients(realm.Clients ?? []));
        warnings.AddRange(ValidateGroups(realm.Groups ?? []));
        warnings.AddRange(ValidateIdentityProviders(realm.IdentityProviders ?? []));

        _logger.LogInformation(
            "Keycloak export validation: realm={Realm} users={Users} clients={Clients} roles={Roles} groups={Groups} idps={Idps}",
            realm.Realm, userCount, clientCount, roleCount, groupCount, idpCount);

        return new MigrationReport
        {
            SourceType = SourceType.ToString(),
            StartedAt = startedAt,
            CompletedAt = DateTimeOffset.UtcNow,
            DryRun = true,
            UsersImported = userCount,
            ClientsImported = clientCount,
            RolesImported = roleCount,
            IdentityProvidersImported = idpCount,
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

        KeycloakRealmExport? realm = await TryParseRealmExportAsync(importData, errors, ct);
        if (realm is null)
            return BuildReport(startedAt, options.DryRun, errors: errors, warnings: warnings);

        List<KeycloakUser> kcUsers = realm.Users ?? [];
        int imported = 0;
        int skipped = 0;
        int errored = 0;

        MigrationConflictResolution resolution = ParseConflictResolution(options.ConflictResolution);

        // Process in batches.
        for (int i = 0; i < kcUsers.Count; i += options.BatchSize)
        {
            List<KeycloakUser> batch = kcUsers.Skip(i).Take(options.BatchSize).ToList();

            foreach (KeycloakUser kcUser in batch)
            {
                ct.ThrowIfCancellationRequested();

                try
                {
                    (bool success, bool wasSkipped) = await ImportSingleUserAsync(
                        kcUser, tenantId, resolution, options.DryRun, warnings, ct);

                    if (wasSkipped) skipped++;
                    else if (success) imported++;
                    else errored++;
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    _logger.LogWarning(ex,
                        "Failed to import Keycloak user {Username}", kcUser.Username);
                    errors.Add($"User '{kcUser.Username}': {ex.Message}");
                    errored++;
                }
            }

            if (!options.DryRun)
                await _db.SaveChangesAsync(ct);
        }

        if (!options.DryRun)
        {
            await _eventPublisher.PublishAsync(new DomainEvent(
                Guid.NewGuid(),
                EventType.UserMigrationCompleted,
                tenantId,
                ActorType.System,
                null,
                "KeycloakMigration",
                null,
                DateTimeOffset.UtcNow,
                null,
                new Dictionary<string, object>
                {
                    ["source_type"] = SourceType.ToString(),
                    ["users_imported"] = imported,
                    ["users_skipped"] = skipped,
                    ["users_errored"] = errored
                }
            ), ct);
        }

        _logger.LogInformation(
            "Keycloak user import: imported={Imported} skipped={Skipped} errored={Errored} dry_run={DryRun}",
            imported, skipped, errored, options.DryRun);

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

        KeycloakRealmExport? realm = await TryParseRealmExportAsync(importData, errors, ct);
        if (realm is null)
            return BuildReport(startedAt, options.DryRun, errors: errors, warnings: warnings);

        List<KeycloakClient> kcClients = realm.Clients ?? [];
        int imported = 0;
        int skipped = 0;
        int errored = 0;

        MigrationConflictResolution resolution = ParseConflictResolution(options.ConflictResolution);

        for (int i = 0; i < kcClients.Count; i += options.BatchSize)
        {
            List<KeycloakClient> batch = kcClients.Skip(i).Take(options.BatchSize).ToList();

            foreach (KeycloakClient kcClient in batch)
            {
                ct.ThrowIfCancellationRequested();

                // Skip internal Keycloak system clients.
                if (IsInternalKeycloakClient(kcClient.ClientId))
                {
                    warnings.Add($"Skipping internal Keycloak client: {kcClient.ClientId}");
                    skipped++;
                    continue;
                }

                try
                {
                    (bool success, bool wasSkipped) = await ImportSingleClientAsync(
                        kcClient, tenantId, resolution, options.DryRun, warnings, ct);

                    if (wasSkipped) skipped++;
                    else if (success) imported++;
                    else errored++;
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    _logger.LogWarning(ex,
                        "Failed to import Keycloak client {ClientId}", kcClient.ClientId);
                    errors.Add($"Client '{kcClient.ClientId}': {ex.Message}");
                    errored++;
                }
            }

            if (!options.DryRun)
                await _db.SaveChangesAsync(ct);
        }

        _logger.LogInformation(
            "Keycloak client import: imported={Imported} skipped={Skipped} errored={Errored} dry_run={DryRun}",
            imported, skipped, errored, options.DryRun);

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

        KeycloakRealmExport? realm = await TryParseRealmExportAsync(importData, errors, ct);
        if (realm is null)
            return BuildReport(startedAt, options.DryRun, errors: errors, warnings: warnings);

        List<KeycloakRole> kcRoles = realm.Roles?.Realm ?? [];
        int imported = 0;
        int skipped = 0;

        MigrationConflictResolution resolution = ParseConflictResolution(options.ConflictResolution);

        for (int i = 0; i < kcRoles.Count; i += options.BatchSize)
        {
            List<KeycloakRole> batch = kcRoles.Skip(i).Take(options.BatchSize).ToList();

            foreach (KeycloakRole kcRole in batch)
            {
                ct.ThrowIfCancellationRequested();

                try
                {
                    (bool success, bool wasSkipped) = await ImportSingleRoleAsync(
                        kcRole, tenantId, resolution, options.DryRun, warnings, ct);

                    if (wasSkipped) skipped++;
                    else if (success) imported++;
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    _logger.LogWarning(ex,
                        "Failed to import Keycloak role {RoleName}", kcRole.Name);
                    errors.Add($"Role '{kcRole.Name}': {ex.Message}");
                }
            }

            if (!options.DryRun)
                await _db.SaveChangesAsync(ct);
        }

        _logger.LogInformation(
            "Keycloak role import: imported={Imported} skipped={Skipped} dry_run={DryRun}",
            imported, skipped, options.DryRun);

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

        // Read stream once and pass the parsed document through each importer phase.
        byte[] rawBytes = await ReadStreamToArrayAsync(importData, ct);

        KeycloakRealmExport? realm = await TryParseRealmExportFromBytesAsync(rawBytes, errors, ct);
        if (realm is null)
            return BuildReport(startedAt, options.DryRun, errors: errors, warnings: warnings);

        int usersImported = 0, usersSkipped = 0, usersErrored = 0;
        int clientsImported = 0, clientsSkipped = 0, clientsErrored = 0;
        int rolesImported = 0, rolesSkipped = 0;

        MigrationConflictResolution resolution = ParseConflictResolution(options.ConflictResolution);

        // Phase 1: Roles (import first so user-role assignments can reference them).
        if (options.ImportRoles)
        {
            foreach (KeycloakRole kcRole in realm.Roles?.Realm ?? [])
            {
                ct.ThrowIfCancellationRequested();
                try
                {
                    (bool ok, bool skip) = await ImportSingleRoleAsync(
                        kcRole, tenantId, resolution, options.DryRun, warnings, ct);
                    if (skip) rolesSkipped++; else if (ok) rolesImported++;
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    errors.Add($"Role '{kcRole.Name}': {ex.Message}");
                }
            }
            if (!options.DryRun) await _db.SaveChangesAsync(ct);
        }

        // Phase 2: Clients.
        if (options.ImportClients)
        {
            foreach (KeycloakClient kcClient in realm.Clients ?? [])
            {
                ct.ThrowIfCancellationRequested();
                if (IsInternalKeycloakClient(kcClient.ClientId))
                {
                    warnings.Add($"Skipping internal Keycloak client: {kcClient.ClientId}");
                    clientsSkipped++;
                    continue;
                }
                try
                {
                    (bool ok, bool skip) = await ImportSingleClientAsync(
                        kcClient, tenantId, resolution, options.DryRun, warnings, ct);
                    if (skip) clientsSkipped++; else if (ok) clientsImported++;
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    errors.Add($"Client '{kcClient.ClientId}': {ex.Message}");
                    clientsErrored++;
                }
            }
            if (!options.DryRun) await _db.SaveChangesAsync(ct);
        }

        // Phase 3: Users.
        if (options.ImportUsers)
        {
            foreach (KeycloakUser kcUser in realm.Users ?? [])
            {
                ct.ThrowIfCancellationRequested();
                try
                {
                    (bool ok, bool skip) = await ImportSingleUserAsync(
                        kcUser, tenantId, resolution, options.DryRun, warnings, ct);
                    if (skip) usersSkipped++; else if (ok) usersImported++; else usersErrored++;
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    errors.Add($"User '{kcUser.Username}': {ex.Message}");
                    usersErrored++;
                }
            }
            if (!options.DryRun) await _db.SaveChangesAsync(ct);
        }

        // Phase 4: Groups (including nested sub-groups).
        int groupsImported = 0, groupsSkipped = 0;
        if (options.ImportRoles) // Groups imported alongside roles
        {
            foreach (KeycloakGroup kcGroup in realm.Groups ?? [])
            {
                ct.ThrowIfCancellationRequested();
                try
                {
                    int count = await ImportGroupRecursiveAsync(
                        kcGroup, tenantId, resolution, options.DryRun, warnings, ct);
                    groupsImported += count;
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    errors.Add($"Group '{kcGroup.Name}': {ex.Message}");
                    groupsSkipped++;
                }
            }
            if (!options.DryRun) await _db.SaveChangesAsync(ct);
        }

        // Phase 5: Identity Providers.
        int idpImported = 0;
        if (options.ImportIdentityProviders)
        {
            foreach (KeycloakIdentityProvider kcIdp in realm.IdentityProviders ?? [])
            {
                ct.ThrowIfCancellationRequested();
                try
                {
                    bool ok = await ImportSingleIdentityProviderAsync(
                        kcIdp, tenantId, resolution, options.DryRun, warnings, ct);
                    if (ok) idpImported++;
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    errors.Add($"IdP '{kcIdp.Alias}': {ex.Message}");
                }
            }
            if (!options.DryRun) await _db.SaveChangesAsync(ct);
        }

        if (!options.DryRun)
        {
            await _eventPublisher.PublishAsync(new DomainEvent(
                Guid.NewGuid(),
                EventType.UserMigrationCompleted,
                tenantId,
                ActorType.System,
                null,
                "KeycloakMigration",
                null,
                DateTimeOffset.UtcNow,
                null,
                new Dictionary<string, object>
                {
                    ["source_type"] = SourceType.ToString(),
                    ["realm"] = realm.Realm ?? string.Empty,
                    ["users_imported"] = usersImported,
                    ["clients_imported"] = clientsImported,
                    ["roles_imported"] = rolesImported,
                    ["groups_imported"] = groupsImported,
                    ["identity_providers_imported"] = idpImported
                }
            ), ct);
        }

        _logger.LogInformation(
            "Keycloak full import complete: users={U} clients={C} roles={R} groups={G} idps={I} dry_run={D}",
            usersImported, clientsImported, rolesImported, groupsImported, idpImported, options.DryRun);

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
            RolesImported = rolesImported,
            RolesSkipped = rolesSkipped,
            IdentityProvidersImported = idpImported,
            Warnings = warnings,
            Errors = errors
        };
    }

    // ── Group and IdP import helpers ─────────────────────────────

    /// <summary>
    /// Recursively imports a Keycloak group and its sub-groups into the Gatekeeper group store.
    /// Returns the total number of groups imported (including nested sub-groups).
    /// </summary>
    private async Task<int> ImportGroupRecursiveAsync(
        KeycloakGroup kcGroup,
        Guid tenantId,
        MigrationConflictResolution resolution,
        bool dryRun,
        List<string> warnings,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(kcGroup.Name))
        {
            warnings.Add($"Skipping group with missing name (id={kcGroup.Id}).");
            return 0;
        }

        int imported = 0;

        Group? existing = await _db.Groups
            .FirstOrDefaultAsync(g => g.TenantId == tenantId && g.Name == kcGroup.Name, ct);

        if (existing is not null)
        {
            if (resolution == MigrationConflictResolution.Skip)
            {
                warnings.Add($"Group '{kcGroup.Name}' already exists — skipped.");
            }
            else if (resolution is MigrationConflictResolution.Overwrite or MigrationConflictResolution.MergeProperties)
            {
                existing.DisplayName = kcGroup.Name;
                existing.Description = $"Imported from Keycloak (path: {kcGroup.Path ?? "/"})";
                existing.UpdatedAt = DateTimeOffset.UtcNow;
                if (!dryRun) imported++;
            }
        }
        else
        {
            if (!dryRun)
            {
                _db.Groups.Add(new Group
                {
                    Id = Guid.NewGuid(),
                    TenantId = tenantId,
                    Name = kcGroup.Name,
                    DisplayName = kcGroup.Name,
                    Description = $"Imported from Keycloak (path: {kcGroup.Path ?? "/"})",
                    IsActive = true,
                    IsDynamic = false,
                    CreatedAt = DateTimeOffset.UtcNow,
                    UpdatedAt = DateTimeOffset.UtcNow
                });
            }
            imported++;
        }

        // Recurse into sub-groups
        foreach (KeycloakGroup sub in kcGroup.SubGroups ?? [])
        {
            ct.ThrowIfCancellationRequested();
            imported += await ImportGroupRecursiveAsync(sub, tenantId, resolution, dryRun, warnings, ct);
        }

        return imported;
    }

    /// <summary>
    /// Imports a single Keycloak identity provider broker configuration into the
    /// Gatekeeper identity provider store. Maps Keycloak provider IDs to
    /// <see cref="IdentityProviderType"/> values.
    /// </summary>
    private async Task<bool> ImportSingleIdentityProviderAsync(
        KeycloakIdentityProvider kcIdp,
        Guid tenantId,
        MigrationConflictResolution resolution,
        bool dryRun,
        List<string> warnings,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(kcIdp.Alias))
        {
            warnings.Add("Skipping IdP with missing alias.");
            return false;
        }

        IdentityProvider? existing = await _db.IdentityProviders
            .FirstOrDefaultAsync(idp => idp.TenantId == tenantId && idp.Name == kcIdp.Alias, ct);

        if (existing is not null)
        {
            if (resolution == MigrationConflictResolution.Skip)
            {
                warnings.Add($"IdP '{kcIdp.Alias}' already exists — skipped.");
                return false;
            }

            existing.DisplayName = kcIdp.DisplayName ?? kcIdp.Alias;
            existing.ProviderType = MapKeycloakProviderType(kcIdp.ProviderId);
            existing.IsActive = kcIdp.Enabled;
            existing.Configuration = System.Text.Json.JsonSerializer.Serialize(kcIdp.Config ?? new());
            existing.UpdatedAt = DateTimeOffset.UtcNow;
            return !dryRun;
        }

        if (!dryRun)
        {
            _db.IdentityProviders.Add(new IdentityProvider
            {
                Id = Guid.NewGuid(),
                TenantId = tenantId,
                Name = kcIdp.Alias,
                DisplayName = kcIdp.DisplayName ?? kcIdp.Alias,
                ProviderType = MapKeycloakProviderType(kcIdp.ProviderId),
                IsActive = kcIdp.Enabled,
                IsAutoLinkEnabled = false,
                Configuration = System.Text.Json.JsonSerializer.Serialize(kcIdp.Config ?? new()),
                CreatedAt = DateTimeOffset.UtcNow,
                UpdatedAt = DateTimeOffset.UtcNow
            });
        }

        return true;
    }

    /// <summary>
    /// Maps a Keycloak provider ID string to the Gatekeeper <see cref="IdentityProviderType"/> enum.
    /// </summary>
    private static IdentityProviderType MapKeycloakProviderType(string? providerId) =>
        providerId?.ToLowerInvariant() switch
        {
            "oidc" or "keycloak-oidc" or "google" or "facebook" or "github" or "microsoft" or "apple" or "linkedin-openid-connect"
                => IdentityProviderType.Oidc,
            "saml" => IdentityProviderType.Saml,
            "ldap" => IdentityProviderType.Ldap,
            _ => IdentityProviderType.Custom
        };

    // ── Single-entity import helpers ─────────────────────────────

    /// <summary>
    /// Imports or updates a single Keycloak user.
    /// Returns (success, wasSkipped).
    /// </summary>
    private async Task<(bool Success, bool Skipped)> ImportSingleUserAsync(
        KeycloakUser kcUser,
        Guid tenantId,
        MigrationConflictResolution resolution,
        bool dryRun,
        List<string> warnings,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(kcUser.Username))
        {
            warnings.Add($"Skipping user with missing username (id={kcUser.Id}).");
            return (false, true);
        }

        User? existing = await _db.Users
            .FirstOrDefaultAsync(
                u => u.TenantId == tenantId
                    && u.Username == kcUser.Username,
                ct);

        if (existing is not null)
        {
            return resolution switch
            {
                MigrationConflictResolution.Skip => (false, true),
                MigrationConflictResolution.Overwrite or
                MigrationConflictResolution.NewestWins or
                MigrationConflictResolution.MergeProperties =>
                    await OverwriteUserAsync(existing, kcUser, dryRun, ct),
                _ => (false, true)
            };
        }

        // Create new user.
        if (!dryRun)
        {
            DateTimeOffset now = DateTimeOffset.UtcNow;
            User user = new()
            {
                Id = Guid.NewGuid(),
                TenantId = tenantId,
                Username = kcUser.Username,
                Email = kcUser.Email ?? string.Empty,
                EmailVerified = kcUser.EmailVerified,
                DisplayName = BuildDisplayName(kcUser),
                IsActive = kcUser.Enabled,
                Status = kcUser.Enabled ? UserStatus.Active : UserStatus.Inactive,
                CreatedAt = now,
                UpdatedAt = now
            };

            _db.Users.Add(user);

            // Attach password credential if Keycloak exported one.
            KeycloakCredential? pwdCred = FindPasswordCredential(kcUser.Credentials);
            if (pwdCred is not null)
            {
                string storedHash = NormalizeKeycloakHash(pwdCred, warnings);
                if (!string.IsNullOrEmpty(storedHash))
                {
                    _db.UserCredentials.Add(new UserCredential
                    {
                        Id = Guid.NewGuid(),
                        UserId = user.Id,
                        CredentialType = CredentialType.Password,
                        HashedValue = storedHash,
                        IsActive = true,
                        CreatedAt = now,
                        UpdatedAt = now
                    });
                }
            }
        }

        return (true, false);
    }

    /// <summary>
    /// Overwrites an existing user's fields from the Keycloak source.
    /// </summary>
    private async Task<(bool Success, bool Skipped)> OverwriteUserAsync(
        User existing,
        KeycloakUser kcUser,
        bool dryRun,
        CancellationToken ct)
    {
        if (!dryRun)
        {
            existing.Email = kcUser.Email ?? existing.Email;
            existing.EmailVerified = kcUser.EmailVerified;
            existing.DisplayName = BuildDisplayName(kcUser) ?? existing.DisplayName;
            existing.IsActive = kcUser.Enabled;
            existing.Status = kcUser.Enabled ? UserStatus.Active : UserStatus.Inactive;
            existing.UpdatedAt = DateTimeOffset.UtcNow;
            _db.Users.Update(existing);
        }

        await Task.CompletedTask;
        return (true, false);
    }

    /// <summary>
    /// Imports or updates a single Keycloak client.
    /// Returns (success, wasSkipped).
    /// </summary>
    private async Task<(bool Success, bool Skipped)> ImportSingleClientAsync(
        KeycloakClient kcClient,
        Guid tenantId,
        MigrationConflictResolution resolution,
        bool dryRun,
        List<string> warnings,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(kcClient.ClientId))
        {
            warnings.Add("Skipping client with missing clientId.");
            return (false, true);
        }

        Client? existing = await _db.Clients
            .FirstOrDefaultAsync(
                c => c.TenantId == tenantId && c.ClientId == kcClient.ClientId,
                ct);

        if (existing is not null)
        {
            return resolution switch
            {
                MigrationConflictResolution.Skip => (false, true),
                _ => await OverwriteClientAsync(existing, kcClient, dryRun, ct)
            };
        }

        if (!dryRun)
        {
            DateTimeOffset now = DateTimeOffset.UtcNow;
            bool isConfidential = !kcClient.PublicClient;

            Client client = new()
            {
                Id = Guid.NewGuid(),
                TenantId = tenantId,
                ClientId = kcClient.ClientId,
                ClientName = kcClient.Name ?? kcClient.ClientId,
                ClientType = isConfidential ? ClientType.Confidential : ClientType.Public,
                IsActive = kcClient.Enabled,
                RequireClientSecret = isConfidential,
                RequirePkce = kcClient.Attributes?.TryGetValue("pkce.code.challenge.method", out _) ?? false,
                AllowedGrantTypes = MapGrantTypes(kcClient),
                AllowOfflineAccess = kcClient.StandardFlowEnabled,
                AccessTokenLifetimeSeconds = 300,
                Description = kcClient.Description,
                AccessTokenFormat = AccessTokenFormat.Jwt,
                CreatedAt = now,
                UpdatedAt = now
            };

            // Redirect URIs.
            foreach (string uri in kcClient.RedirectUris ?? [])
            {
                client.RedirectUris.Add(new ClientRedirectUri
                {
                    Id = Guid.NewGuid(),
                    ClientId = client.Id,
                    Uri = uri,
                    CreatedAt = now
                });
            }

            _db.Clients.Add(client);

            // Secret: Keycloak exports the plaintext secret for confidential clients.
            if (isConfidential && !string.IsNullOrWhiteSpace(kcClient.Secret))
            {
                _db.ClientSecrets.Add(new ClientSecret
                {
                    Id = Guid.NewGuid(),
                    ClientId = client.Id,
                    HashedValue = _passwordHasher.HashPassword(kcClient.Secret),
                    Description = "Migrated from Keycloak",
                    IsActive = true,
                    CreatedAt = now
                });
            }
        }

        return (true, false);
    }

    /// <summary>
    /// Overwrites an existing client's fields from the Keycloak source.
    /// </summary>
    private async Task<(bool Success, bool Skipped)> OverwriteClientAsync(
        Client existing,
        KeycloakClient kcClient,
        bool dryRun,
        CancellationToken ct)
    {
        if (!dryRun)
        {
            existing.ClientName = kcClient.Name ?? existing.ClientName;
            existing.IsActive = kcClient.Enabled;
            existing.AllowedGrantTypes = MapGrantTypes(kcClient);
            existing.Description = kcClient.Description ?? existing.Description;
            existing.UpdatedAt = DateTimeOffset.UtcNow;
            _db.Clients.Update(existing);
        }

        await Task.CompletedTask;
        return (true, false);
    }

    /// <summary>
    /// Imports or updates a single Keycloak realm role.
    /// Returns (success, wasSkipped).
    /// </summary>
    private async Task<(bool Success, bool Skipped)> ImportSingleRoleAsync(
        KeycloakRole kcRole,
        Guid tenantId,
        MigrationConflictResolution resolution,
        bool dryRun,
        List<string> warnings,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(kcRole.Name))
        {
            warnings.Add("Skipping role with missing name.");
            return (false, true);
        }

        Role? existing = await _db.Roles
            .FirstOrDefaultAsync(
                r => r.TenantId == tenantId && r.Name == kcRole.Name,
                ct);

        if (existing is not null)
        {
            return resolution switch
            {
                MigrationConflictResolution.Skip => (false, true),
                _ => await OverwriteRoleAsync(existing, kcRole, dryRun, ct)
            };
        }

        if (!dryRun)
        {
            DateTimeOffset now = DateTimeOffset.UtcNow;
            _db.Roles.Add(new Role
            {
                Id = Guid.NewGuid(),
                TenantId = tenantId,
                Name = kcRole.Name,
                DisplayName = kcRole.Name,
                Description = kcRole.Description,
                IsActive = true,
                CreatedAt = now,
                UpdatedAt = now
            });
        }

        return (true, false);
    }

    /// <summary>
    /// Overwrites an existing role's fields from the Keycloak source.
    /// </summary>
    private async Task<(bool Success, bool Skipped)> OverwriteRoleAsync(
        Role existing,
        KeycloakRole kcRole,
        bool dryRun,
        CancellationToken ct)
    {
        if (!dryRun)
        {
            existing.Description = kcRole.Description ?? existing.Description;
            existing.UpdatedAt = DateTimeOffset.UtcNow;
            _db.Roles.Update(existing);
        }

        await Task.CompletedTask;
        return (true, false);
    }

    // ── Stream / parsing helpers ─────────────────────────────────

    /// <summary>
    /// Reads the entire stream into a byte array for multi-pass access.
    /// </summary>
    private static async Task<byte[]> ReadStreamToArrayAsync(Stream stream, CancellationToken ct)
    {
        using MemoryStream ms = new();
        await stream.CopyToAsync(ms, ct);
        return ms.ToArray();
    }

    /// <summary>
    /// Attempts to parse a Keycloak realm export JSON from a <see cref="Stream"/>.
    /// Appends parse errors to <paramref name="errors"/> and returns <c>null</c> on failure.
    /// </summary>
    private async Task<KeycloakRealmExport?> TryParseRealmExportAsync(
        Stream stream, List<string> errors, CancellationToken ct)
    {
        byte[] bytes = await ReadStreamToArrayAsync(stream, ct);
        return await TryParseRealmExportFromBytesAsync(bytes, errors, ct);
    }

    /// <summary>
    /// Parses a Keycloak realm export from a pre-read byte array.
    /// </summary>
    private async Task<KeycloakRealmExport?> TryParseRealmExportFromBytesAsync(
        byte[] bytes, List<string> errors, CancellationToken ct)
    {
        try
        {
            KeycloakRealmExport? realm = JsonSerializer.Deserialize<KeycloakRealmExport>(
                bytes, JsonOptions);

            if (realm is null)
            {
                errors.Add("JSON deserialized to null — ensure the export contains a realm object.");
                return null;
            }

            return realm;
        }
        catch (JsonException ex)
        {
            _logger.LogWarning(ex, "Failed to parse Keycloak realm export JSON");
            errors.Add($"JSON parse error: {ex.Message}");
            return null;
        }
    }

    // ── Keycloak-specific helpers ────────────────────────────────

    /// <summary>
    /// Detects and normalises a Keycloak exported credential hash into a format
    /// suitable for storage in <see cref="UserCredential.HashedValue"/>. Supported
    /// algorithms: bcrypt, pbkdf2-sha256, argon2.
    /// </summary>
    private static string NormalizeKeycloakHash(
        KeycloakCredential cred, List<string> warnings)
    {
        string? algorithm = cred.Algorithm ?? cred.Type;

        if (string.IsNullOrWhiteSpace(algorithm))
        {
            warnings.Add(
                "Credential has no algorithm identifier — skipping password hash import.");
            return string.Empty;
        }

        string algo = algorithm.ToLowerInvariant();

        // bcrypt — store as-is; UserMigrationService handles on-login rehash.
        if (algo.Contains("bcrypt"))
        {
            string? hash = cred.HashedSaltedValue ?? cred.Value;
            if (!string.IsNullOrWhiteSpace(hash))
                return hash;
        }

        // pbkdf2-sha256 — encode as a recognisable prefixed string.
        if (algo.Contains("pbkdf2") || algo.Contains("sha256"))
        {
            string? hash = cred.HashedSaltedValue ?? cred.Value;
            string? salt = cred.Salt;
            if (!string.IsNullOrWhiteSpace(hash))
            {
                return string.IsNullOrWhiteSpace(salt)
                    ? $"$pbkdf2-sha256${hash}"
                    : $"$pbkdf2-sha256${cred.HashIterations}${salt}${hash}";
            }
        }

        // argon2 — store the encoded argon2 string directly.
        if (algo.Contains("argon2"))
        {
            string? hash = cred.HashedSaltedValue ?? cred.Value;
            if (!string.IsNullOrWhiteSpace(hash))
                return hash;
        }

        warnings.Add(
            $"Unsupported credential algorithm '{algorithm}' — skipping password hash import.");
        return string.Empty;
    }

    /// <summary>
    /// Finds the primary password credential from a Keycloak user's credentials list.
    /// </summary>
    private static KeycloakCredential? FindPasswordCredential(
        List<KeycloakCredential>? credentials)
    {
        if (credentials is null or { Count: 0 })
            return null;

        return credentials.FirstOrDefault(c =>
            string.Equals(c.Type, "password", StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>
    /// Builds a display name from Keycloak's firstName/lastName fields.
    /// </summary>
    private static string? BuildDisplayName(KeycloakUser kcUser)
    {
        string firstName = kcUser.FirstName ?? string.Empty;
        string lastName = kcUser.LastName ?? string.Empty;
        string combined = $"{firstName} {lastName}".Trim();
        return string.IsNullOrWhiteSpace(combined) ? null : combined;
    }

    /// <summary>
    /// Maps Keycloak client flow flags to an OAuth grant_types comma-separated string.
    /// </summary>
    private static string MapGrantTypes(KeycloakClient kcClient)
    {
        List<string> grants = [];

        if (kcClient.StandardFlowEnabled)
            grants.Add("authorization_code");

        if (kcClient.ImplicitFlowEnabled)
            grants.Add("implicit");

        if (kcClient.ServiceAccountsEnabled)
            grants.Add("client_credentials");

        if (kcClient.DirectAccessGrantsEnabled)
            grants.Add("password");

        if (grants.Count == 0)
            grants.Add("authorization_code");

        return string.Join(",", grants);
    }

    /// <summary>
    /// Returns <c>true</c> for built-in Keycloak system clients that should not be migrated.
    /// </summary>
    private static bool IsInternalKeycloakClient(string? clientId) =>
        clientId is "account" or "account-console" or "admin-cli"
            or "broker" or "master-realm" or "security-admin-console";

    /// <summary>
    /// Parses a conflict resolution string into the <see cref="MigrationConflictResolution"/> enum.
    /// Defaults to <see cref="MigrationConflictResolution.Skip"/> for unrecognised values.
    /// </summary>
    private static MigrationConflictResolution ParseConflictResolution(string value) =>
        value.ToLowerInvariant() switch
        {
            "overwrite" => MigrationConflictResolution.Overwrite,
            "newest_wins" => MigrationConflictResolution.NewestWins,
            "merge_properties" => MigrationConflictResolution.MergeProperties,
            _ => MigrationConflictResolution.Skip
        };

    /// <summary>
    /// Validates that user records in the export have the minimum required fields.
    /// </summary>
    private static IEnumerable<string> ValidateUsers(List<KeycloakUser> users)
    {
        int idx = 0;
        foreach (KeycloakUser u in users)
        {
            if (string.IsNullOrWhiteSpace(u.Username))
                yield return $"User[{idx}] has no username.";
            idx++;
        }
    }

    /// <summary>
    /// Validates that client records in the export have the minimum required fields.
    /// </summary>
    private static IEnumerable<string> ValidateClients(List<KeycloakClient> clients)
    {
        int idx = 0;
        foreach (KeycloakClient c in clients)
        {
            if (string.IsNullOrWhiteSpace(c.ClientId))
                yield return $"Client[{idx}] has no clientId.";
            idx++;
        }
    }

    /// <summary>
    /// Validates that group records in the export have the minimum required fields.
    /// </summary>
    private static IEnumerable<string> ValidateGroups(List<KeycloakGroup> groups)
    {
        int idx = 0;
        foreach (KeycloakGroup g in groups)
        {
            if (string.IsNullOrWhiteSpace(g.Name))
                yield return $"Group[{idx}] has no name.";
            idx++;
        }
    }

    /// <summary>
    /// Validates that identity provider records in the export have the minimum required fields.
    /// </summary>
    private static IEnumerable<string> ValidateIdentityProviders(List<KeycloakIdentityProvider> idps)
    {
        int idx = 0;
        foreach (KeycloakIdentityProvider idp in idps)
        {
            if (string.IsNullOrWhiteSpace(idp.Alias))
                yield return $"IdentityProvider[{idx}] has no alias.";
            idx++;
        }
    }

    /// <summary>
    /// Recursively counts groups (including nested sub-groups) for validation reporting.
    /// </summary>
    private static int CountGroupsRecursive(List<KeycloakGroup> groups)
    {
        int count = groups.Count;
        foreach (KeycloakGroup g in groups)
        {
            count += CountGroupsRecursive(g.SubGroups ?? []);
        }
        return count;
    }

    /// <summary>
    /// Constructs an empty <see cref="MigrationReport"/> from accumulated errors/warnings.
    /// </summary>
    private MigrationReport BuildReport(
        DateTimeOffset startedAt, bool dryRun,
        List<string> errors, List<string> warnings) =>
        new()
        {
            SourceType = SourceType.ToString(),
            StartedAt = startedAt,
            CompletedAt = DateTimeOffset.UtcNow,
            DryRun = dryRun,
            Warnings = warnings,
            Errors = errors
        };

    // ── Private Keycloak JSON schema models ───────────────────────

    /// <summary>
    /// Top-level Keycloak realm export document.
    /// </summary>
    private sealed class KeycloakRealmExport
    {
        /// <summary>Realm identifier (e.g. "master" or "my-org").</summary>
        public string? Realm { get; set; }

        /// <summary>Users exported from the realm.</summary>
        public List<KeycloakUser>? Users { get; set; }

        /// <summary>Clients (applications) exported from the realm.</summary>
        public List<KeycloakClient>? Clients { get; set; }

        /// <summary>Role definitions exported from the realm.</summary>
        public KeycloakRoles? Roles { get; set; }

        /// <summary>Groups exported from the realm (including nested sub-groups).</summary>
        public List<KeycloakGroup>? Groups { get; set; }

        /// <summary>Identity provider broker configurations exported from the realm.</summary>
        public List<KeycloakIdentityProvider>? IdentityProviders { get; set; }
    }

    /// <summary>Roles container within a Keycloak realm export.</summary>
    private sealed class KeycloakRoles
    {
        /// <summary>Realm-level roles.</summary>
        public List<KeycloakRole>? Realm { get; set; }
    }

    /// <summary>A Keycloak user entry within a realm export.</summary>
    private sealed class KeycloakUser
    {
        /// <summary>Keycloak internal user UUID.</summary>
        public string? Id { get; set; }

        /// <summary>Login username.</summary>
        public string? Username { get; set; }

        /// <summary>Primary email address.</summary>
        public string? Email { get; set; }

        /// <summary>Whether the email has been verified.</summary>
        public bool EmailVerified { get; set; }

        /// <summary>First name (given name).</summary>
        public string? FirstName { get; set; }

        /// <summary>Last name (family name).</summary>
        public string? LastName { get; set; }

        /// <summary>Whether the account is enabled.</summary>
        public bool Enabled { get; set; }

        /// <summary>Exported password credentials.</summary>
        public List<KeycloakCredential>? Credentials { get; set; }

        /// <summary>Realm-level role mappings assigned to the user.</summary>
        public List<string>? RealmRoles { get; set; }
    }

    /// <summary>A Keycloak credential entry (password hash export).</summary>
    private sealed class KeycloakCredential
    {
        /// <summary>Credential type (e.g. "password").</summary>
        public string? Type { get; set; }

        /// <summary>Hash algorithm identifier (e.g. "bcrypt", "pbkdf2-sha256", "argon2").</summary>
        public string? Algorithm { get; set; }

        /// <summary>The primary hash value (Keycloak ≥ 18 format).</summary>
        public string? Value { get; set; }

        /// <summary>Hashed-and-salted value used in older Keycloak exports.</summary>
        public string? HashedSaltedValue { get; set; }

        /// <summary>Salt bytes (base64-encoded) used in older Keycloak exports.</summary>
        public string? Salt { get; set; }

        /// <summary>Hash iteration count for PBKDF2.</summary>
        public int HashIterations { get; set; }
    }

    /// <summary>A Keycloak OAuth client (application) entry.</summary>
    private sealed class KeycloakClient
    {
        /// <summary>OAuth client_id string.</summary>
        public string? ClientId { get; set; }

        /// <summary>Human-readable client name.</summary>
        public string? Name { get; set; }

        /// <summary>Optional description.</summary>
        public string? Description { get; set; }

        /// <summary>Whether the client is enabled.</summary>
        public bool Enabled { get; set; }

        /// <summary>Whether this is a public (non-confidential) client.</summary>
        public bool PublicClient { get; set; }

        /// <summary>Client secret (present for confidential clients).</summary>
        public string? Secret { get; set; }

        /// <summary>Allowed redirect URIs.</summary>
        public List<string>? RedirectUris { get; set; }

        /// <summary>Whether the authorization code (standard) flow is enabled.</summary>
        public bool StandardFlowEnabled { get; set; }

        /// <summary>Whether the implicit flow is enabled.</summary>
        public bool ImplicitFlowEnabled { get; set; }

        /// <summary>Whether client credentials (service account) flow is enabled.</summary>
        public bool ServiceAccountsEnabled { get; set; }

        /// <summary>Whether the resource owner password credentials flow is enabled.</summary>
        public bool DirectAccessGrantsEnabled { get; set; }

        /// <summary>Additional Keycloak-specific client attributes.</summary>
        public Dictionary<string, string>? Attributes { get; set; }
    }

    /// <summary>A Keycloak realm-level role definition.</summary>
    private sealed class KeycloakRole
    {
        /// <summary>Role name (e.g. "admin", "user").</summary>
        public string? Name { get; set; }

        /// <summary>Optional description of the role.</summary>
        public string? Description { get; set; }

        /// <summary>Whether this is a composite role composed of other roles.</summary>
        public bool Composite { get; set; }
    }

    /// <summary>A Keycloak group entry, supporting nested sub-groups.</summary>
    private sealed class KeycloakGroup
    {
        /// <summary>Keycloak internal group UUID.</summary>
        public string? Id { get; set; }

        /// <summary>Group name.</summary>
        public string? Name { get; set; }

        /// <summary>Group path (e.g. "/engineering/backend").</summary>
        public string? Path { get; set; }

        /// <summary>Nested sub-groups.</summary>
        public List<KeycloakGroup>? SubGroups { get; set; }
    }

    /// <summary>A Keycloak identity provider broker configuration.</summary>
    private sealed class KeycloakIdentityProvider
    {
        /// <summary>Internal alias used as identifier (e.g. "google", "saml-corp").</summary>
        public string? Alias { get; set; }

        /// <summary>Display name shown to users.</summary>
        public string? DisplayName { get; set; }

        /// <summary>Provider ID indicating the protocol (e.g. "oidc", "saml", "google", "facebook").</summary>
        public string? ProviderId { get; set; }

        /// <summary>Whether this identity provider is currently enabled.</summary>
        public bool Enabled { get; set; }

        /// <summary>Provider-specific configuration key-value pairs.</summary>
        public Dictionary<string, string>? Config { get; set; }
    }
}
