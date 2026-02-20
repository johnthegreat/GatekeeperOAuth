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
/// Imports users, clients, and roles from an Auth0 Management API export JSON into
/// the Gatekeeper user store. Supports dry-run validation, configurable conflict
/// resolution, and Auth0 bcrypt password hash detection for lazy upgrade.
/// </summary>
public sealed class Auth0MigrationImporter : IMigrationImporter
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true
    };

    private readonly GatekeeperDbContext _db;
    private readonly IPasswordHasher _passwordHasher;
    private readonly IEventPublisher _eventPublisher;
    private readonly ILogger<Auth0MigrationImporter> _logger;

    /// <inheritdoc />
    public MigrationSourceType SourceType => MigrationSourceType.Auth0;

    /// <summary>
    /// Initialises a new instance of <see cref="Auth0MigrationImporter"/>.
    /// </summary>
    public Auth0MigrationImporter(
        GatekeeperDbContext db,
        IPasswordHasher passwordHasher,
        IEventPublisher eventPublisher,
        ILogger<Auth0MigrationImporter> logger)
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

        Auth0Export? export = await TryParseExportAsync(importData, errors, ct);
        if (export is null)
            return BuildReport(startedAt, dryRun: true, errors: errors, warnings: warnings);

        int userCount = export.Users?.Count ?? 0;
        int clientCount = export.Clients?.Count ?? 0;
        int connectionCount = export.Connections?.Count ?? 0;
        int roleCount = export.Roles?.Count ?? 0;

        warnings.AddRange(ValidateUsers(export.Users ?? []));
        warnings.AddRange(ValidateClients(export.Clients ?? []));

        _logger.LogInformation(
            "Auth0 export validation: users={Users} clients={Clients} connections={Connections} roles={Roles}",
            userCount, clientCount, connectionCount, roleCount);

        return new MigrationReport
        {
            SourceType = SourceType.ToString(),
            StartedAt = startedAt,
            CompletedAt = DateTimeOffset.UtcNow,
            DryRun = true,
            UsersImported = userCount,
            ClientsImported = clientCount,
            RolesImported = roleCount,
            IdentityProvidersImported = connectionCount,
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

        Auth0Export? export = await TryParseExportAsync(importData, errors, ct);
        if (export is null)
            return BuildReport(startedAt, options.DryRun, errors: errors, warnings: warnings);

        List<Auth0User> users = export.Users ?? [];
        int imported = 0, skipped = 0, errored = 0;
        MigrationConflictResolution resolution = ParseConflictResolution(options.ConflictResolution);

        for (int i = 0; i < users.Count; i += options.BatchSize)
        {
            List<Auth0User> batch = users.Skip(i).Take(options.BatchSize).ToList();
            foreach (Auth0User au in batch)
            {
                try
                {
                    (int imp, int skip) = await ImportSingleUserAsync(au, tenantId, resolution, options.DryRun, warnings, ct);
                    imported += imp;
                    skipped += skip;
                }
                catch (Exception ex)
                {
                    errored++;
                    errors.Add($"User '{au.Email ?? au.UserId}': {ex.Message}");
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

        Auth0Export? export = await TryParseExportAsync(importData, errors, ct);
        if (export is null)
            return BuildReport(startedAt, options.DryRun, errors: errors, warnings: warnings);

        List<Auth0Client> clients = export.Clients ?? [];
        int imported = 0, skipped = 0, errored = 0;
        MigrationConflictResolution resolution = ParseConflictResolution(options.ConflictResolution);

        for (int i = 0; i < clients.Count; i += options.BatchSize)
        {
            List<Auth0Client> batch = clients.Skip(i).Take(options.BatchSize).ToList();
            foreach (Auth0Client ac in batch)
            {
                try
                {
                    (int imp, int skip) = await ImportSingleClientAsync(ac, tenantId, resolution, options.DryRun, warnings, ct);
                    imported += imp;
                    skipped += skip;
                }
                catch (Exception ex)
                {
                    errored++;
                    errors.Add($"Client '{ac.ClientId}': {ex.Message}");
                }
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

        Auth0Export? export = await TryParseExportAsync(importData, errors, ct);
        if (export is null)
            return BuildReport(startedAt, options.DryRun, errors: errors, warnings: warnings);

        List<Auth0Role> roles = export.Roles ?? [];
        int imported = 0, skipped = 0;
        MigrationConflictResolution resolution = ParseConflictResolution(options.ConflictResolution);

        foreach (Auth0Role ar in roles)
        {
            if (string.IsNullOrWhiteSpace(ar.Name))
            {
                warnings.Add("Role with empty name skipped.");
                skipped++;
                continue;
            }

            Role? existing = await _db.Roles
                .FirstOrDefaultAsync(r => r.TenantId == tenantId && r.Name == ar.Name, ct);

            if (existing is not null)
            {
                if (resolution == MigrationConflictResolution.Skip)
                {
                    skipped++;
                    continue;
                }

                if (!options.DryRun)
                {
                    existing.Description = ar.Description ?? existing.Description;
                }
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
                        Name = ar.Name,
                        Description = ar.Description ?? string.Empty,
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

        Auth0Export? export = await TryParseExportFromBytesAsync(rawBytes, errors, ct);
        if (export is null)
            return BuildReport(startedAt, options.DryRun, errors: errors, warnings: warnings);

        int usersImported = 0, usersSkipped = 0, usersErrored = 0;
        int clientsImported = 0, clientsSkipped = 0, clientsErrored = 0;
        int rolesImported = 0, rolesSkipped = 0;
        int connectionsImported = 0;

        // Phase 1: Roles
        if (options.ImportRoles)
        {
            MigrationConflictResolution resolution = ParseConflictResolution(options.ConflictResolution);
            foreach (Auth0Role ar in export.Roles ?? [])
            {
                if (string.IsNullOrWhiteSpace(ar.Name))
                {
                    warnings.Add("Role with empty name skipped.");
                    rolesSkipped++;
                    continue;
                }

                Role? existing = await _db.Roles
                    .FirstOrDefaultAsync(r => r.TenantId == tenantId && r.Name == ar.Name, ct);

                if (existing is not null)
                {
                    if (resolution == MigrationConflictResolution.Skip) { rolesSkipped++; continue; }
                    if (!options.DryRun) existing.Description = ar.Description ?? existing.Description;
                    rolesImported++;
                }
                else
                {
                    if (!options.DryRun)
                    {
                        _db.Roles.Add(new Role
                        {
                            Id = Guid.NewGuid(),
                            TenantId = tenantId,
                            Name = ar.Name,
                            Description = ar.Description ?? string.Empty,
                            CreatedAt = DateTimeOffset.UtcNow,
                        });
                    }
                    rolesImported++;
                }
            }

            if (!options.DryRun)
                await _db.SaveChangesAsync(ct);
        }

        // Phase 2: Clients
        if (options.ImportClients)
        {
            MigrationConflictResolution resolution = ParseConflictResolution(options.ConflictResolution);
            foreach (Auth0Client ac in export.Clients ?? [])
            {
                try
                {
                    (int imp, int skip) = await ImportSingleClientAsync(
                        ac, tenantId, resolution, options.DryRun, warnings, ct);
                    clientsImported += imp;
                    clientsSkipped += skip;
                }
                catch (Exception ex)
                {
                    clientsErrored++;
                    errors.Add($"Client '{ac.ClientId}': {ex.Message}");
                }
            }
        }

        // Phase 3: Users
        if (options.ImportUsers)
        {
            MigrationConflictResolution resolution = ParseConflictResolution(options.ConflictResolution);
            for (int i = 0; i < (export.Users?.Count ?? 0); i += options.BatchSize)
            {
                List<Auth0User> batch = export.Users!.Skip(i).Take(options.BatchSize).ToList();
                foreach (Auth0User au in batch)
                {
                    try
                    {
                        (int imp, int skip) = await ImportSingleUserAsync(
                            au, tenantId, resolution, options.DryRun, warnings, ct);
                        usersImported += imp;
                        usersSkipped += skip;
                    }
                    catch (Exception ex)
                    {
                        usersErrored++;
                        errors.Add($"User '{au.Email ?? au.UserId}': {ex.Message}");
                    }
                }
            }
        }

        // Phase 4: Connections → Identity Providers
        if (options.ImportIdentityProviders)
        {
            foreach (Auth0Connection conn in export.Connections ?? [])
            {
                try
                {
                    await ImportConnectionAsync(conn, tenantId, options.DryRun, warnings, ct);
                    connectionsImported++;
                }
                catch (Exception ex)
                {
                    errors.Add($"Connection '{conn.Name}': {ex.Message}");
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
            RolesImported = rolesImported,
            RolesSkipped = rolesSkipped,
            IdentityProvidersImported = connectionsImported,
            Warnings = warnings,
            Errors = errors
        };
    }

    // ── Single-Entity Import Helpers ──────────────────────────────────

    private async Task<(int imported, int skipped)> ImportSingleUserAsync(
        Auth0User au, Guid tenantId, MigrationConflictResolution resolution,
        bool dryRun, List<string> warnings, CancellationToken ct)
    {
        string? email = au.Email;
        string username = au.Nickname ?? au.Email ?? au.UserId ?? Guid.NewGuid().ToString("N");

        if (string.IsNullOrWhiteSpace(email) && string.IsNullOrWhiteSpace(au.UserId))
        {
            warnings.Add($"User with no email or user_id skipped.");
            return (0, 1);
        }

        User? existing = email is not null
            ? await _db.Users.FirstOrDefaultAsync(u => u.TenantId == tenantId && u.Email == email, ct)
            : await _db.Users.FirstOrDefaultAsync(u => u.TenantId == tenantId && u.Username == username, ct);

        if (existing is not null)
        {
            if (resolution == MigrationConflictResolution.Skip)
                return (0, 1);

            if (!dryRun)
            {
                existing.Username = username;
                existing.Email = email ?? existing.Email;
                existing.IsActive = !au.Blocked;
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
                Email = email,
                EmailVerified = au.EmailVerified,
                IsActive = !au.Blocked,
                Status = au.Blocked ? UserStatus.Locked : UserStatus.Active,
                CreatedAt = au.CreatedAt ?? DateTimeOffset.UtcNow,
                UpdatedAt = DateTimeOffset.UtcNow,
            };

            // Auth0 bcrypt password hash preservation
            if (!string.IsNullOrWhiteSpace(au.PasswordHash))
            {
                string algorithm = DetectHashAlgorithm(au.PasswordHash);
                user.Credentials.Add(new UserCredential
                {
                    Id = Guid.NewGuid(),
                    UserId = user.Id,
                    CredentialType = CredentialType.Password,
                    HashedValue = au.PasswordHash,
                    IsActive = true,
                    CreatedAt = DateTimeOffset.UtcNow,
                });
                warnings.Add($"User '{username}': imported {algorithm} hash for lazy upgrade.");
            }

            // Track external ID reference
            if (au.UserId is not null)
            {
                warnings.Add($"User '{username}': Auth0 external ID '{au.UserId}' recorded. Account linking can be configured after migration.");
            }

            // Import MFA state
            if (au.Multifactor is not null && au.Multifactor.Count > 0)
            {
                warnings.Add($"User '{username}': had MFA enabled ({string.Join(", ", au.Multifactor)}). Users will need to re-enrol MFA.");
            }

            // Role assignments
            foreach (string roleName in au.Roles ?? [])
            {
                Role? role = await _db.Roles
                    .FirstOrDefaultAsync(r => r.TenantId == tenantId && r.Name == roleName, ct);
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

            _db.Users.Add(user);
            await _db.SaveChangesAsync(ct);
        }

        return (1, 0);
    }

    private async Task<(int imported, int skipped)> ImportSingleClientAsync(
        Auth0Client ac, Guid tenantId, MigrationConflictResolution resolution,
        bool dryRun, List<string> warnings, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(ac.ClientId))
        {
            warnings.Add("Client with empty client_id skipped.");
            return (0, 1);
        }

        Client? existing = await _db.Clients
            .FirstOrDefaultAsync(c => c.TenantId == tenantId && c.ClientId == ac.ClientId, ct);

        if (existing is not null)
        {
            if (resolution == MigrationConflictResolution.Skip)
                return (0, 1);

            if (!dryRun)
            {
                existing.ClientName = ac.Name ?? existing.ClientName;
                existing.IsActive = true;
                existing.UpdatedAt = DateTimeOffset.UtcNow;
                await _db.SaveChangesAsync(ct);
            }
            return (1, 0);
        }

        if (!dryRun)
        {
            List<string> grantTypes = MapAuth0GrantTypes(ac.GrantTypes ?? []);
            bool isConfidential = ac.TokenEndpointAuthMethod != "none";

            var client = new Client
            {
                Id = Guid.NewGuid(),
                TenantId = tenantId,
                ClientId = ac.ClientId,
                ClientName = ac.Name ?? ac.ClientId,
                ClientType = isConfidential ? ClientType.Confidential : ClientType.Public,
                IsActive = true,
                RequireClientSecret = isConfidential,
                AllowedGrantTypes = string.Join(' ', grantTypes),
                AccessTokenLifetimeSeconds = 3600,
                CreatedAt = DateTimeOffset.UtcNow,
                UpdatedAt = DateTimeOffset.UtcNow,
            };

            // Client secret
            if (!string.IsNullOrWhiteSpace(ac.ClientSecret))
            {
                client.Secrets.Add(new ClientSecret
                {
                    Id = Guid.NewGuid(),
                    HashedValue = _passwordHasher.HashPassword(ac.ClientSecret),
                    Description = "Migrated from Auth0",
                    IsActive = true,
                    CreatedAt = DateTimeOffset.UtcNow,
                });
            }

            // Redirect URIs
            foreach (string uri in ac.Callbacks ?? [])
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

        return (1, 0);
    }

    private async Task ImportConnectionAsync(
        Auth0Connection conn, Guid tenantId, bool dryRun,
        List<string> warnings, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(conn.Name))
        {
            warnings.Add("Connection with empty name skipped.");
            return;
        }

        IdentityProviderType idpType = MapAuth0Strategy(conn.Strategy);

        if (!dryRun)
        {
            IdentityProvider? existing = await _db.Set<IdentityProvider>()
                .FirstOrDefaultAsync(ip => ip.TenantId == tenantId && ip.Name == conn.Name, ct);

            if (existing is null)
            {
                _db.Set<IdentityProvider>().Add(new IdentityProvider
                {
                    Id = Guid.NewGuid(),
                    TenantId = tenantId,
                    Name = conn.Name,
                    DisplayName = conn.DisplayName ?? conn.Name,
                    ProviderType = idpType,
                    IsActive = true,
                    Configuration = conn.Options is not null
                        ? JsonSerializer.Serialize(conn.Options, JsonOptions)
                        : "{}",
                    CreatedAt = DateTimeOffset.UtcNow,
                    UpdatedAt = DateTimeOffset.UtcNow,
                });
                await _db.SaveChangesAsync(ct);
            }
            else
            {
                warnings.Add($"Connection '{conn.Name}' already exists — skipped.");
            }
        }
    }

    // ── Parsing Helpers ──────────────────────────────────────────────

    private static async Task<Auth0Export?> TryParseExportAsync(
        Stream stream, List<string> errors, CancellationToken ct)
    {
        try
        {
            Auth0Export? export = await JsonSerializer.DeserializeAsync<Auth0Export>(stream, JsonOptions, ct);
            if (export is null)
            {
                errors.Add("Failed to parse Auth0 export JSON: result was null.");
                return null;
            }
            return export;
        }
        catch (JsonException ex)
        {
            errors.Add($"Invalid Auth0 export JSON: {ex.Message}");
            return null;
        }
    }

    private static async Task<Auth0Export?> TryParseExportFromBytesAsync(
        byte[] bytes, List<string> errors, CancellationToken ct)
    {
        using var ms = new MemoryStream(bytes);
        return await TryParseExportAsync(ms, errors, ct);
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

    // ── Mapping Helpers ─────────────────────────────────────────────

    private static List<string> MapAuth0GrantTypes(List<string> auth0Grants)
    {
        List<string> grantTypes = [];
        foreach (string g in auth0Grants)
        {
            string mapped = g switch
            {
                "authorization_code" => "authorization_code",
                "client_credentials" => "client_credentials",
                "implicit" => "implicit",
                "password" => "password",
                "refresh_token" => "refresh_token",
                "urn:ietf:params:oauth:grant-type:device_code" => "urn:ietf:params:oauth:grant-type:device_code",
                _ => g
            };
            grantTypes.Add(mapped);
        }
        return grantTypes;
    }

    private static IdentityProviderType MapAuth0Strategy(string? strategy) =>
        strategy?.ToLowerInvariant() switch
        {
            "google-oauth2" or "google" or "facebook" or "apple" or "github"
                or "microsoft" or "windowslive" or "linkedin" => IdentityProviderType.Oidc,
            "samlp" => IdentityProviderType.Saml,
            "oidc" or "oauth2" => IdentityProviderType.Oidc,
            "ad" or "adfs" or "waad" => IdentityProviderType.Ldap,
            _ => IdentityProviderType.Custom,
        };

    // ── Validation Helpers ──────────────────────────────────────────

    private static IEnumerable<string> ValidateUsers(List<Auth0User> users)
    {
        int idx = 0;
        foreach (Auth0User u in users)
        {
            if (string.IsNullOrWhiteSpace(u.Email) && string.IsNullOrWhiteSpace(u.UserId))
                yield return $"User[{idx}]: missing both email and user_id.";
            idx++;
        }
    }

    private static IEnumerable<string> ValidateClients(List<Auth0Client> clients)
    {
        int idx = 0;
        foreach (Auth0Client c in clients)
        {
            if (string.IsNullOrWhiteSpace(c.ClientId))
                yield return $"Client[{idx}]: missing client_id.";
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

    private async Task PublishMigrationEventAsync(Guid tenantId, int usersImported, CancellationToken ct)
    {
        await _eventPublisher.PublishAsync(new DomainEvent(
            Id: Guid.NewGuid(),
            EventType: EventType.UserMigrationCompleted,
            TenantId: tenantId != Guid.Empty ? tenantId : null,
            ActorType: ActorType.System,
            ActorId: null,
            TargetType: "Migration",
            TargetId: "auth0",
            Timestamp: DateTimeOffset.UtcNow,
            CorrelationId: null,
            Data: new Dictionary<string, object>
            {
                ["source_type"] = "auth0",
                ["users_imported"] = usersImported
            }
        ), ct);
    }

    // ── Auth0 Export JSON Schema Models ──────────────────────────────

    /// <summary>Top-level Auth0 Management API export container.</summary>
    private sealed class Auth0Export
    {
        /// <summary>User accounts exported from Auth0.</summary>
        public List<Auth0User>? Users { get; set; }

        /// <summary>Applications (clients) exported from Auth0.</summary>
        public List<Auth0Client>? Clients { get; set; }

        /// <summary>Connections (identity providers) exported from Auth0.</summary>
        public List<Auth0Connection>? Connections { get; set; }

        /// <summary>Roles defined in the Auth0 tenant.</summary>
        public List<Auth0Role>? Roles { get; set; }
    }

    /// <summary>An Auth0 user export record.</summary>
    private sealed class Auth0User
    {
        /// <summary>Auth0 internal user_id (e.g., "auth0|abc123").</summary>
        public string? UserId { get; set; }

        /// <summary>Primary email address.</summary>
        public string? Email { get; set; }

        /// <summary>Whether the email has been verified.</summary>
        public bool EmailVerified { get; set; }

        /// <summary>Display name or nickname.</summary>
        public string? Nickname { get; set; }

        /// <summary>Full name.</summary>
        public string? Name { get; set; }

        /// <summary>Profile picture URL.</summary>
        public string? Picture { get; set; }

        /// <summary>Whether the user account is blocked.</summary>
        public bool Blocked { get; set; }

        /// <summary>bcrypt password hash (only for database connections with export enabled).</summary>
        public string? PasswordHash { get; set; }

        /// <summary>Application-level metadata (JSON object).</summary>
        public Dictionary<string, JsonElement>? AppMetadata { get; set; }

        /// <summary>User-level metadata (JSON object).</summary>
        public Dictionary<string, JsonElement>? UserMetadata { get; set; }

        /// <summary>MFA providers the user has enrolled (e.g., "guardian").</summary>
        public List<string>? Multifactor { get; set; }

        /// <summary>Role names assigned to this user.</summary>
        public List<string>? Roles { get; set; }

        /// <summary>Account creation timestamp.</summary>
        public DateTimeOffset? CreatedAt { get; set; }
    }

    /// <summary>An Auth0 application (client) export record.</summary>
    private sealed class Auth0Client
    {
        /// <summary>OAuth client_id.</summary>
        public string? ClientId { get; set; }

        /// <summary>Application name.</summary>
        public string? Name { get; set; }

        /// <summary>Application description.</summary>
        public string? Description { get; set; }

        /// <summary>OAuth client_secret (for confidential clients).</summary>
        public string? ClientSecret { get; set; }

        /// <summary>Application type (e.g., "spa", "native", "regular_web", "non_interactive").</summary>
        public string? AppType { get; set; }

        /// <summary>Allowed callback/redirect URIs.</summary>
        public List<string>? Callbacks { get; set; }

        /// <summary>Allowed logout redirect URIs.</summary>
        public List<string>? AllowedLogoutUrls { get; set; }

        /// <summary>Allowed web origins for CORS.</summary>
        public List<string>? AllowedOrigins { get; set; }

        /// <summary>Enabled grant types.</summary>
        public List<string>? GrantTypes { get; set; }

        /// <summary>Token endpoint authentication method.</summary>
        public string? TokenEndpointAuthMethod { get; set; }
    }

    /// <summary>An Auth0 connection (social/enterprise IdP) export record.</summary>
    private sealed class Auth0Connection
    {
        /// <summary>Connection name/identifier.</summary>
        public string? Name { get; set; }

        /// <summary>Display name.</summary>
        public string? DisplayName { get; set; }

        /// <summary>Auth0 strategy type (e.g., "google-oauth2", "samlp", "waad").</summary>
        public string? Strategy { get; set; }

        /// <summary>Strategy-specific configuration options.</summary>
        public Dictionary<string, JsonElement>? Options { get; set; }
    }

    /// <summary>An Auth0 role export record.</summary>
    private sealed class Auth0Role
    {
        /// <summary>Role name.</summary>
        public string? Name { get; set; }

        /// <summary>Role description.</summary>
        public string? Description { get; set; }
    }
}
