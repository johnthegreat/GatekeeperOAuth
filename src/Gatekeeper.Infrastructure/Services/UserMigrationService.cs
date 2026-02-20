using System.Globalization;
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
/// Implements lazy password migration from bcrypt to Argon2id on first login,
/// and bulk user import from JSON and CSV streams.
/// </summary>
public sealed class UserMigrationService : IUserMigrationService
{
    private readonly GatekeeperDbContext _db;
    private readonly IPasswordHasher _passwordHasher;
    private readonly IUserService _userService;
    private readonly IEventPublisher _eventPublisher;
    private readonly ITenantProvider _tenantProvider;
    private readonly ILogger<UserMigrationService> _logger;

    /// <summary>
    /// Initialises a new instance of <see cref="UserMigrationService"/>.
    /// </summary>
    public UserMigrationService(
        GatekeeperDbContext db,
        IPasswordHasher passwordHasher,
        IUserService userService,
        IEventPublisher eventPublisher,
        ITenantProvider tenantProvider,
        ILogger<UserMigrationService> logger)
    {
        _db = db;
        _passwordHasher = passwordHasher;
        _userService = userService;
        _eventPublisher = eventPublisher;
        _tenantProvider = tenantProvider;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<bool> TryMigrateLegacyHashAsync(
        Guid userId, string plainPassword, CancellationToken ct)
    {
        UserCredential? credential = await _db.UserCredentials
            .FirstOrDefaultAsync(
                c => c.UserId == userId
                    && c.CredentialType == CredentialType.Password
                    && c.IsActive,
                ct);

        if (credential is null)
            return false;

        // Only attempt migration if the stored hash is a bcrypt hash.
        if (!IsBcryptHash(credential.HashedValue))
            return false;

        // Verify the plaintext password against the legacy bcrypt hash.
        bool verified = VerifyBcryptHash(plainPassword, credential.HashedValue);
        if (!verified)
            return false;

        // Re-hash with the current Argon2id hasher and persist.
        string newHash = _passwordHasher.HashPassword(plainPassword);
        credential.HashedValue = newHash;
        credential.UpdatedAt = DateTimeOffset.UtcNow;
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation(
            "Migrated legacy bcrypt hash to Argon2id for user {UserId}", userId);

        // Publish domain event.
        Guid? tenantId = _tenantProvider.GetCurrentTenantId();
        await _eventPublisher.PublishAsync(new DomainEvent(
            Guid.NewGuid(),
            EventType.UserMigrationCompleted,
            tenantId,
            ActorType.System,
            null,
            "User",
            userId.ToString(),
            DateTimeOffset.UtcNow,
            null,
            new Dictionary<string, object>
            {
                ["migration_type"] = "bcrypt_to_argon2id",
                ["user_id"] = userId.ToString()
            }
        ), ct);

        return true;
    }

    /// <inheritdoc />
    public async Task<int> ImportUsersFromJsonAsync(Stream jsonStream, CancellationToken ct)
    {
        using StreamReader reader = new(jsonStream);
        string jsonContent = await reader.ReadToEndAsync(ct);

        JsonElement[] records;
        try
        {
            records = JsonSerializer.Deserialize<JsonElement[]>(jsonContent,
                new JsonSerializerOptions { PropertyNameCaseInsensitive = true }) ?? [];
        }
        catch (JsonException ex)
        {
            _logger.LogWarning(ex, "Failed to parse JSON import stream");
            return 0;
        }

        int imported = 0;
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        foreach (JsonElement record in records)
        {
            try
            {
                string username = GetJsonString(record, "username");
                string email = GetJsonString(record, "email");
                string password = GetJsonString(record, "password");

                if (string.IsNullOrWhiteSpace(username) ||
                    string.IsNullOrWhiteSpace(email) ||
                    string.IsNullOrWhiteSpace(password))
                {
                    _logger.LogWarning(
                        "Skipping JSON record with missing required fields (username, email, password)");
                    continue;
                }

                string? displayName = record.TryGetProperty("display_name", out JsonElement dn)
                    ? dn.GetString()
                    : record.TryGetProperty("displayName", out JsonElement dn2)
                        ? dn2.GetString()
                        : null;

                var user = new User
                {
                    TenantId = tenantId,
                    Username = username,
                    Email = email,
                    DisplayName = displayName
                };

                await _userService.CreateAsync(user, password, ct);
                imported++;
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Failed to import user from JSON record");
            }
        }

        // Publish completion event.
        await _eventPublisher.PublishAsync(new DomainEvent(
            Guid.NewGuid(),
            EventType.UserMigrationCompleted,
            tenantId,
            ActorType.System,
            null,
            "UserImport",
            null,
            DateTimeOffset.UtcNow,
            null,
            new Dictionary<string, object>
            {
                ["import_format"] = "json",
                ["total_records"] = records.Length,
                ["imported_count"] = imported
            }
        ), ct);

        _logger.LogInformation(
            "JSON import completed: {Imported}/{Total} users imported",
            imported, records.Length);

        return imported;
    }

    /// <inheritdoc />
    public async Task<int> ImportUsersFromCsvAsync(Stream csvStream, CancellationToken ct)
    {
        using StreamReader reader = new(csvStream);

        // Read header line.
        string? headerLine = await reader.ReadLineAsync(ct);
        if (string.IsNullOrWhiteSpace(headerLine))
            return 0;

        string[] headers = headerLine.Split(',')
            .Select(h => h.Trim().ToLower(CultureInfo.InvariantCulture))
            .ToArray();

        int usernameIdx = Array.IndexOf(headers, "username");
        int emailIdx = Array.IndexOf(headers, "email");
        int passwordIdx = Array.IndexOf(headers, "password");
        int displayNameIdx = Array.IndexOf(headers, "display_name");

        if (usernameIdx < 0 || emailIdx < 0 || passwordIdx < 0)
        {
            _logger.LogWarning(
                "CSV import requires 'username', 'email', and 'password' columns in header");
            return 0;
        }

        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        int imported = 0;
        int totalRows = 0;

        while (!reader.EndOfStream)
        {
            string? line = await reader.ReadLineAsync(ct);
            if (string.IsNullOrWhiteSpace(line))
                continue;

            totalRows++;
            string[] fields = ParseCsvLine(line);

            try
            {
                string username = fields.Length > usernameIdx ? fields[usernameIdx].Trim() : string.Empty;
                string email = fields.Length > emailIdx ? fields[emailIdx].Trim() : string.Empty;
                string password = fields.Length > passwordIdx ? fields[passwordIdx].Trim() : string.Empty;
                string? displayName = displayNameIdx >= 0 && fields.Length > displayNameIdx
                    ? fields[displayNameIdx].Trim()
                    : null;

                if (string.IsNullOrWhiteSpace(username) ||
                    string.IsNullOrWhiteSpace(email) ||
                    string.IsNullOrWhiteSpace(password))
                {
                    _logger.LogWarning("Skipping CSV row {Row} with missing required fields", totalRows);
                    continue;
                }

                var user = new User
                {
                    TenantId = tenantId,
                    Username = username,
                    Email = email,
                    DisplayName = string.IsNullOrWhiteSpace(displayName) ? null : displayName
                };

                await _userService.CreateAsync(user, password, ct);
                imported++;
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Failed to import user from CSV row {Row}", totalRows);
            }
        }

        // Publish completion event.
        await _eventPublisher.PublishAsync(new DomainEvent(
            Guid.NewGuid(),
            EventType.UserMigrationCompleted,
            tenantId,
            ActorType.System,
            null,
            "UserImport",
            null,
            DateTimeOffset.UtcNow,
            null,
            new Dictionary<string, object>
            {
                ["import_format"] = "csv",
                ["total_records"] = totalRows,
                ["imported_count"] = imported
            }
        ), ct);

        _logger.LogInformation(
            "CSV import completed: {Imported}/{Total} users imported",
            imported, totalRows);

        return imported;
    }

    // ── Private helpers ─────────────────────────────────────────

    /// <summary>
    /// Checks whether a stored hash has a bcrypt prefix (<c>$2a$</c> or <c>$2b$</c>).
    /// </summary>
    private static bool IsBcryptHash(string hash) =>
        hash.StartsWith("$2a$", StringComparison.Ordinal) ||
        hash.StartsWith("$2b$", StringComparison.Ordinal);

    /// <summary>
    /// Verifies a plaintext password against a bcrypt hash using BCrypt.Net.
    /// </summary>
    private static bool VerifyBcryptHash(string plainPassword, string bcryptHash)
    {
        try
        {
            return BCrypt.Net.BCrypt.Verify(plainPassword, bcryptHash);
        }
        catch
        {
            // If verification throws (corrupted hash, etc.), return false.
            return false;
        }
    }

    /// <summary>
    /// Extracts a string property from a <see cref="JsonElement"/>, checking multiple name variants.
    /// </summary>
    private static string GetJsonString(JsonElement element, string propertyName)
    {
        if (element.TryGetProperty(propertyName, out JsonElement prop))
            return prop.GetString() ?? string.Empty;

        // Also try snake_case variant.
        string snakeCase = propertyName.ToLower(CultureInfo.InvariantCulture);
        if (element.TryGetProperty(snakeCase, out JsonElement snakeProp))
            return snakeProp.GetString() ?? string.Empty;

        return string.Empty;
    }

    /// <summary>
    /// Parses a single CSV line, handling quoted fields that may contain commas.
    /// </summary>
    private static string[] ParseCsvLine(string line)
    {
        List<string> fields = [];
        bool inQuotes = false;
        int fieldStart = 0;

        for (int i = 0; i < line.Length; i++)
        {
            if (line[i] == '"')
            {
                inQuotes = !inQuotes;
            }
            else if (line[i] == ',' && !inQuotes)
            {
                fields.Add(UnquoteCsvField(line[fieldStart..i]));
                fieldStart = i + 1;
            }
        }

        fields.Add(UnquoteCsvField(line[fieldStart..]));
        return [.. fields];
    }

    /// <summary>
    /// Removes surrounding quotes and unescapes doubled quotes in a CSV field.
    /// </summary>
    private static string UnquoteCsvField(string field)
    {
        string trimmed = field.Trim();
        if (trimmed.Length >= 2 && trimmed[0] == '"' && trimmed[^1] == '"')
        {
            trimmed = trimmed[1..^1].Replace("\"\"", "\"");
        }
        return trimmed;
    }
}
