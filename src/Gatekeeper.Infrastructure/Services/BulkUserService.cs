using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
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
/// Implements bulk user export and import for administrative use.
/// Exports stream users from PostgreSQL with cursor-based pagination and
/// never include password hashes or other credential secrets.
/// Imports validate, deduplicate, and persist users in batches of 100.
/// </summary>
public sealed class BulkUserService : IBulkUserService
{
    private const int ImportBatchSize = 100;
    private const int MaxPageSize = 1000;
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);

    // RFC 5322 simplified — sufficient for import validation purposes.
    private static readonly Regex EmailRegex =
        new(@"^[^@\s]+@[^@\s]+\.[^@\s]+$", RegexOptions.Compiled | RegexOptions.IgnoreCase);

    // Usernames: 3–64 alphanumeric characters, underscores, hyphens, or dots.
    private static readonly Regex UsernameRegex =
        new(@"^[a-zA-Z0-9_\-.]{3,64}$", RegexOptions.Compiled);

    private readonly GatekeeperDbContext _db;
    private readonly IPasswordHasher _passwordHasher;
    private readonly ITenantProvider _tenantProvider;
    private readonly IEventPublisher _eventPublisher;
    private readonly ILogger<BulkUserService> _logger;

    /// <summary>
    /// Initialises a new instance of <see cref="BulkUserService"/>.
    /// </summary>
    public BulkUserService(
        GatekeeperDbContext db,
        IPasswordHasher passwordHasher,
        ITenantProvider tenantProvider,
        IEventPublisher eventPublisher,
        ILogger<BulkUserService> logger)
    {
        _db = db;
        _passwordHasher = passwordHasher;
        _tenantProvider = tenantProvider;
        _eventPublisher = eventPublisher;
        _logger = logger;
    }

    // ── Export ────────────────────────────────────────────────────────

    /// <inheritdoc />
    public async Task<Stream> ExportUsersAsync(
        string format,
        string? cursor,
        int pageSize,
        CancellationToken ct)
    {
        pageSize = Math.Clamp(pageSize, 1, MaxPageSize);
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        // TODO:HOOK:PRE_EXPORT — Phase 5: Pre-export validation hook

        await _eventPublisher.PublishAsync(new DomainEvent(
            Id: Guid.NewGuid(),
            EventType: EventType.BulkExportStarted,
            TenantId: tenantId,
            ActorType: ActorType.Admin,
            ActorId: null,
            TargetType: "User",
            TargetId: null,
            Timestamp: DateTimeOffset.UtcNow,
            CorrelationId: null,
            Data: new Dictionary<string, object>
            {
                ["format"] = format,
                ["pageSize"] = pageSize
            }), ct);

        // Decode cursor: base64(string of last-seen CreatedAt ISO + "|" + last-seen Id)
        DateTimeOffset? cursorTime = null;
        Guid? cursorId = null;
        if (!string.IsNullOrWhiteSpace(cursor))
        {
            (cursorTime, cursorId) = DecodeCursor(cursor);
        }

        IQueryable<User> query = _db.Users
            .AsNoTracking()
            .Where(u => u.TenantId == tenantId);

        if (cursorTime.HasValue && cursorId.HasValue)
        {
            query = query.Where(u =>
                u.CreatedAt > cursorTime.Value ||
                (u.CreatedAt == cursorTime.Value && u.Id.CompareTo(cursorId.Value) > 0));
        }

        List<User> users = await query
            .OrderBy(u => u.CreatedAt)
            .ThenBy(u => u.Id)
            .Take(pageSize)
            .ToListAsync(ct);

        string? nextCursor = users.Count == pageSize
            ? EncodeCursor(users[^1].CreatedAt, users[^1].Id)
            : null;

        MemoryStream stream = new();

        if (format.Equals("csv", StringComparison.OrdinalIgnoreCase))
        {
            await WriteCsvAsync(stream, users, nextCursor, ct);
        }
        else
        {
            await WriteJsonAsync(stream, users, nextCursor, ct);
        }

        stream.Seek(0, SeekOrigin.Begin);

        await _eventPublisher.PublishAsync(new DomainEvent(
            Id: Guid.NewGuid(),
            EventType: EventType.BulkExportCompleted,
            TenantId: tenantId,
            ActorType: ActorType.Admin,
            ActorId: null,
            TargetType: "User",
            TargetId: null,
            Timestamp: DateTimeOffset.UtcNow,
            CorrelationId: null,
            Data: new Dictionary<string, object>
            {
                ["format"] = format,
                ["count"] = users.Count
            }), ct);

        _logger.LogInformation(
            "Bulk export completed: {Count} users, format={Format}",
            users.Count, format);

        return stream;
    }

    // ── Import ────────────────────────────────────────────────────────

    /// <inheritdoc />
    public async Task<BulkImportResult> ImportUsersAsync(
        Stream data,
        string format,
        string hashAlgorithm,
        bool dryRun,
        CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        await _eventPublisher.PublishAsync(new DomainEvent(
            Id: Guid.NewGuid(),
            EventType: EventType.BulkImportStarted,
            TenantId: tenantId,
            ActorType: ActorType.Admin,
            ActorId: null,
            TargetType: "User",
            TargetId: null,
            Timestamp: DateTimeOffset.UtcNow,
            CorrelationId: null,
            Data: new Dictionary<string, object>
            {
                ["format"] = format,
                ["hashAlgorithm"] = hashAlgorithm,
                ["dryRun"] = dryRun
            }), ct);

        List<ImportRow> rows;
        try
        {
            rows = format.Equals("csv", StringComparison.OrdinalIgnoreCase)
                ? ParseCsvRows(data)
                : await ParseJsonRowsAsync(data, ct);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to parse bulk import payload (format={Format})", format);

            await _eventPublisher.PublishAsync(new DomainEvent(
                Id: Guid.NewGuid(),
                EventType: EventType.BulkImportFailed,
                TenantId: tenantId,
                ActorType: ActorType.Admin,
                ActorId: null,
                TargetType: "User",
                TargetId: null,
                Timestamp: DateTimeOffset.UtcNow,
                CorrelationId: null,
                Data: new Dictionary<string, object>
                {
                    ["reason"] = "parse_error",
                    ["message"] = ex.Message
                }), ct);

            return new BulkImportResult(
                TotalRows: 0,
                SuccessCount: 0,
                FailureCount: 0,
                Errors:
                [
                    new BulkImportRowError(0, "file", $"Could not parse import file: {ex.Message}")
                ],
                IsDryRun: dryRun,
                JobId: null);
        }

        List<BulkImportRowError> errors = [];
        int successCount = 0;

        // Collect emails and usernames seen so far in this batch for intra-batch duplicate check.
        HashSet<string> batchEmails = new(StringComparer.OrdinalIgnoreCase);
        HashSet<string> batchUsernames = new(StringComparer.OrdinalIgnoreCase);

        // Stage valid users for batch persistence.
        List<(int RowNumber, User User, string PasswordHash)> staged = [];

        // ── Validate all rows ────────────────────────────────────────
        for (int i = 0; i < rows.Count; i++)
        {
            ImportRow row = rows[i];
            int rowNumber = i + 1;
            bool rowValid = true;

            // Required: email
            if (string.IsNullOrWhiteSpace(row.Email))
            {
                errors.Add(new BulkImportRowError(rowNumber, "email", "Email is required."));
                rowValid = false;
            }
            else if (!EmailRegex.IsMatch(row.Email))
            {
                errors.Add(new BulkImportRowError(rowNumber, "email", $"'{row.Email}' is not a valid email address."));
                rowValid = false;
            }

            // Required: username (may be derived from email prefix if omitted)
            string username = string.IsNullOrWhiteSpace(row.Username)
                ? DeriveUsername(row.Email)
                : row.Username;

            if (!UsernameRegex.IsMatch(username))
            {
                errors.Add(new BulkImportRowError(rowNumber, "username",
                    $"'{username}' is not a valid username (3–64 chars, alphanumeric/_/-./)."));
                rowValid = false;
            }

            // Hash format verification
            if (!string.IsNullOrWhiteSpace(row.PasswordHash))
            {
                string? formatError = ValidateHashFormat(row.PasswordHash, hashAlgorithm, rowNumber);
                if (formatError is not null)
                {
                    errors.Add(new BulkImportRowError(rowNumber, "password_hash", formatError));
                    rowValid = false;
                }
            }

            if (!rowValid)
                continue;

            // Intra-batch duplicate check
            if (!batchEmails.Add(row.Email!))
            {
                errors.Add(new BulkImportRowError(rowNumber, "email",
                    $"Duplicate email '{row.Email}' within import batch."));
                continue;
            }

            if (!batchUsernames.Add(username))
            {
                errors.Add(new BulkImportRowError(rowNumber, "username",
                    $"Duplicate username '{username}' within import batch."));
                continue;
            }

            staged.Add((rowNumber, new User
            {
                TenantId = tenantId,
                Email = row.Email!,
                Username = username,
                DisplayName = row.DisplayName,
                IsActive = row.IsActive ?? true,
                Status = UserStatus.Active,
                CreatedAt = DateTimeOffset.UtcNow,
                UpdatedAt = DateTimeOffset.UtcNow
            }, row.PasswordHash ?? string.Empty));
        }

        // ── Process in batches of ImportBatchSize ────────────────────
        for (int batchStart = 0; batchStart < staged.Count; batchStart += ImportBatchSize)
        {
            List<(int RowNumber, User User, string PasswordHash)> batch =
                staged.Skip(batchStart).Take(ImportBatchSize).ToList();

            // Gather all emails and usernames in this batch for DB duplicate check.
            string[] batchEmailList = batch.Select(b => b.User.Email).ToArray();
            string[] batchUsernameList = batch.Select(b => b.User.Username).ToArray();

            HashSet<string> existingEmails = (await _db.Users
                .AsNoTracking()
                .Where(u => u.TenantId == tenantId && batchEmailList.Contains(u.Email))
                .Select(u => u.Email)
                .ToListAsync(ct))
                .ToHashSet(StringComparer.OrdinalIgnoreCase);

            HashSet<string> existingUsernames = (await _db.Users
                .AsNoTracking()
                .Where(u => u.TenantId == tenantId && batchUsernameList.Contains(u.Username))
                .Select(u => u.Username)
                .ToListAsync(ct))
                .ToHashSet(StringComparer.OrdinalIgnoreCase);

            foreach ((int rowNumber, User user, string rawPasswordHash) in batch)
            {
                if (existingEmails.Contains(user.Email))
                {
                    errors.Add(new BulkImportRowError(rowNumber, "email",
                        $"Email '{user.Email}' already exists in the system."));
                    continue;
                }

                if (existingUsernames.Contains(user.Username))
                {
                    errors.Add(new BulkImportRowError(rowNumber, "username",
                        $"Username '{user.Username}' already exists in the system."));
                    continue;
                }

                // Compute final password hash
                string finalHash = ComputeFinalHash(rawPasswordHash, hashAlgorithm);

                user.Id = Guid.NewGuid();
                user.Credentials =
                [
                    new UserCredential
                    {
                        Id = Guid.NewGuid(),
                        UserId = user.Id,
                        CredentialType = CredentialType.Password,
                        HashedValue = finalHash,
                        IsActive = true,
                        CreatedAt = DateTimeOffset.UtcNow,
                        UpdatedAt = DateTimeOffset.UtcNow
                    }
                ];

                if (!dryRun)
                {
                    _db.Users.Add(user);
                }

                successCount++;
            }

            if (!dryRun)
            {
                await _db.SaveChangesAsync(ct);
                // Detach to keep the context lightweight for large imports.
                _db.ChangeTracker.Clear();
            }
        }

        int failureCount = errors.Count;

        EventType completionEvent = failureCount == rows.Count && rows.Count > 0
            ? EventType.BulkImportFailed
            : EventType.BulkImportCompleted;

        await _eventPublisher.PublishAsync(new DomainEvent(
            Id: Guid.NewGuid(),
            EventType: completionEvent,
            TenantId: tenantId,
            ActorType: ActorType.Admin,
            ActorId: null,
            TargetType: "User",
            TargetId: null,
            Timestamp: DateTimeOffset.UtcNow,
            CorrelationId: null,
            Data: new Dictionary<string, object>
            {
                ["totalRows"] = rows.Count,
                ["successCount"] = successCount,
                ["failureCount"] = failureCount,
                ["dryRun"] = dryRun
            }), ct);

        _logger.LogInformation(
            "Bulk import {Status}: total={Total} success={Success} failures={Failures} dryRun={DryRun}",
            dryRun ? "dry-run" : "completed",
            rows.Count, successCount, failureCount, dryRun);

        return new BulkImportResult(
            TotalRows: rows.Count,
            SuccessCount: successCount,
            FailureCount: failureCount,
            Errors: errors.AsReadOnly(),
            IsDryRun: dryRun,
            JobId: null);
    }

    // ── Job Status (stub for future async support) ────────────────────

    /// <inheritdoc />
    public Task<BulkJobStatus?> GetJobStatusAsync(Guid jobId, CancellationToken ct)
    {
        // Phase 5 uses synchronous import only. Background jobs are a future extension.
        // Return null to indicate the job ID is not known.
        return Task.FromResult<BulkJobStatus?>(null);
    }

    // ── CSV helpers ───────────────────────────────────────────────────

    private static async Task WriteCsvAsync(
        Stream stream, IReadOnlyList<User> users, string? nextCursor, CancellationToken ct)
    {
        StreamWriter writer = new(stream, Encoding.UTF8, leaveOpen: true);
        await using (writer.ConfigureAwait(false))
        {
            // Header row — NO password hashes or secrets.
            await writer.WriteLineAsync("id,email,username,is_active,created_at,next_cursor");

            for (int i = 0; i < users.Count; i++)
            {
                User u = users[i];
                string cursorCell = i == users.Count - 1 && nextCursor is not null
                    ? CsvEscape(nextCursor)
                    : string.Empty;

                await writer.WriteLineAsync(
                    $"{u.Id},{CsvEscape(u.Email)},{CsvEscape(u.Username)},{(u.IsActive ? "true" : "false")},{u.CreatedAt:O},{cursorCell}");
            }
        }
    }

    private static async Task WriteJsonAsync(
        Stream stream, IReadOnlyList<User> users, string? nextCursor, CancellationToken ct)
    {
        var payload = new
        {
            data = users.Select(u => new
            {
                id = u.Id,
                email = u.Email,
                username = u.Username,
                is_active = u.IsActive,
                created_at = u.CreatedAt
            }),
            next_cursor = nextCursor
        };

        await JsonSerializer.SerializeAsync(stream, payload, JsonOptions, ct);
    }

    private static List<ImportRow> ParseCsvRows(Stream data)
    {
        List<ImportRow> rows = [];
        using StreamReader reader = new(data, Encoding.UTF8, leaveOpen: true);

        string? headerLine = reader.ReadLine();
        if (headerLine is null)
            return rows;

        string[] headers = SplitCsvLine(headerLine);
        int emailIdx = Array.FindIndex(headers, h => h.Equals("email", StringComparison.OrdinalIgnoreCase));
        int usernameIdx = Array.FindIndex(headers, h => h.Equals("username", StringComparison.OrdinalIgnoreCase));
        int passwordHashIdx = Array.FindIndex(headers, h => h.Equals("password_hash", StringComparison.OrdinalIgnoreCase));
        int displayNameIdx = Array.FindIndex(headers, h => h.Equals("display_name", StringComparison.OrdinalIgnoreCase));
        int isActiveIdx = Array.FindIndex(headers, h => h.Equals("is_active", StringComparison.OrdinalIgnoreCase));

        string? line;
        while ((line = reader.ReadLine()) is not null)
        {
            if (string.IsNullOrWhiteSpace(line))
                continue;

            string[] fields = SplitCsvLine(line);

            rows.Add(new ImportRow(
                Email: GetField(fields, emailIdx),
                Username: GetField(fields, usernameIdx),
                PasswordHash: GetField(fields, passwordHashIdx),
                DisplayName: GetField(fields, displayNameIdx),
                IsActive: ParseBool(GetField(fields, isActiveIdx))
            ));
        }

        return rows;
    }

    private static async Task<List<ImportRow>> ParseJsonRowsAsync(Stream data, CancellationToken ct)
    {
        using JsonDocument doc = await JsonDocument.ParseAsync(data, default, ct);

        if (doc.RootElement.ValueKind != JsonValueKind.Array)
            throw new InvalidOperationException("JSON import payload must be a top-level array.");

        List<ImportRow> rows = [];
        foreach (JsonElement element in doc.RootElement.EnumerateArray())
        {
            rows.Add(new ImportRow(
                Email: GetJsonString(element, "email"),
                Username: GetJsonString(element, "username"),
                PasswordHash: GetJsonString(element, "password_hash"),
                DisplayName: GetJsonString(element, "display_name"),
                IsActive: GetJsonBool(element, "is_active")
            ));
        }

        return rows;
    }

    // ── Cursor helpers ────────────────────────────────────────────────

    private static string EncodeCursor(DateTimeOffset createdAt, Guid id)
    {
        string raw = $"{createdAt:O}|{id}";
        return Convert.ToBase64String(Encoding.UTF8.GetBytes(raw));
    }

    private static (DateTimeOffset? Time, Guid? Id) DecodeCursor(string cursor)
    {
        try
        {
            string raw = Encoding.UTF8.GetString(Convert.FromBase64String(cursor));
            int sep = raw.LastIndexOf('|');
            if (sep < 0)
                return (null, null);

            if (DateTimeOffset.TryParse(raw[..sep], CultureInfo.InvariantCulture,
                    DateTimeStyles.RoundtripKind, out DateTimeOffset time)
                && Guid.TryParse(raw[(sep + 1)..], out Guid id))
            {
                return (time, id);
            }
        }
        catch
        {
            // Ignore malformed cursor — fall back to full scan.
        }

        return (null, null);
    }

    // ── Hash format validation ────────────────────────────────────────

    private static string? ValidateHashFormat(string hash, string hashAlgorithm, int rowNumber)
    {
        return hashAlgorithm.ToLowerInvariant() switch
        {
            "argon2id" when !hash.StartsWith("$argon2id$", StringComparison.Ordinal) =>
                $"Password hash at row {rowNumber} does not match declared format 'argon2id' (expected prefix '$argon2id$').",

            "bcrypt" when !hash.StartsWith("$2", StringComparison.Ordinal) =>
                $"Password hash at row {rowNumber} does not match declared format 'bcrypt' (expected prefix '$2a$', '$2b$', or '$2y$').",

            // plaintext — no structural validation required.
            _ => null
        };
    }

    private string ComputeFinalHash(string rawPasswordHash, string hashAlgorithm)
    {
        if (hashAlgorithm.Equals("plaintext", StringComparison.OrdinalIgnoreCase))
        {
            // Hash with Argon2id before storage.
            return string.IsNullOrWhiteSpace(rawPasswordHash)
                ? _passwordHasher.HashPassword(Guid.NewGuid().ToString()) // random for users with no password
                : _passwordHasher.HashPassword(rawPasswordHash);
        }

        // Pre-hashed (argon2id or bcrypt) — store as-is.
        return rawPasswordHash;
    }

    // ── Misc helpers ──────────────────────────────────────────────────

    private static string DeriveUsername(string? email)
    {
        if (string.IsNullOrWhiteSpace(email))
            return Guid.NewGuid().ToString("N")[..8];

        string local = email.Split('@')[0];
        // Remove characters not permitted in usernames.
        string cleaned = Regex.Replace(local, @"[^a-zA-Z0-9_\-.]", "_");
        if (cleaned.Length < 3)
            cleaned = cleaned + "_user";
        if (cleaned.Length > 64)
            cleaned = cleaned[..64];
        return cleaned;
    }

    private static string CsvEscape(string value)
    {
        if (value.Contains(',') || value.Contains('"') || value.Contains('\n'))
            return $"\"{value.Replace("\"", "\"\"")}\"";
        return value;
    }

    private static string[] SplitCsvLine(string line)
    {
        // Minimal CSV parser — handles double-quoted fields.
        List<string> fields = [];
        bool inQuotes = false;
        StringBuilder current = new();

        for (int i = 0; i < line.Length; i++)
        {
            char c = line[i];
            if (inQuotes)
            {
                if (c == '"')
                {
                    if (i + 1 < line.Length && line[i + 1] == '"')
                    {
                        current.Append('"');
                        i++;
                    }
                    else
                    {
                        inQuotes = false;
                    }
                }
                else
                {
                    current.Append(c);
                }
            }
            else
            {
                if (c == '"')
                {
                    inQuotes = true;
                }
                else if (c == ',')
                {
                    fields.Add(current.ToString().Trim());
                    current.Clear();
                }
                else
                {
                    current.Append(c);
                }
            }
        }

        fields.Add(current.ToString().Trim());
        return fields.ToArray();
    }

    private static string? GetField(string[] fields, int index)
        => index >= 0 && index < fields.Length && !string.IsNullOrWhiteSpace(fields[index])
            ? fields[index]
            : null;

    private static bool? ParseBool(string? value)
    {
        if (value is null) return null;
        return value.Equals("true", StringComparison.OrdinalIgnoreCase) ||
               value.Equals("1", StringComparison.Ordinal) ||
               value.Equals("yes", StringComparison.OrdinalIgnoreCase);
    }

    private static string? GetJsonString(JsonElement element, string propertyName)
    {
        return element.TryGetProperty(propertyName, out JsonElement prop)
               && prop.ValueKind == JsonValueKind.String
            ? prop.GetString()
            : null;
    }

    private static bool? GetJsonBool(JsonElement element, string propertyName)
    {
        if (!element.TryGetProperty(propertyName, out JsonElement prop))
            return null;
        return prop.ValueKind switch
        {
            JsonValueKind.True => true,
            JsonValueKind.False => false,
            _ => null
        };
    }

    // ── Private record for a single import row ────────────────────────

    private sealed record ImportRow(
        string? Email,
        string? Username,
        string? PasswordHash,
        string? DisplayName,
        bool? IsActive
    );
}
