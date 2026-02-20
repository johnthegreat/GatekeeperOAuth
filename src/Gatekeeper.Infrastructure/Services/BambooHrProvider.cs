using System.Net.Http.Json;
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
/// HRIS provider for BambooHR REST API.
/// Syncs employee directory to Gatekeeper users and department hierarchy to groups.
/// </summary>
public sealed class BambooHrProvider : IHrisProvider
{
    private readonly GatekeeperDbContext _db;
    private readonly IPasswordHasher _passwordHasher;
    private readonly IEventPublisher _eventPublisher;
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly ILogger<BambooHrProvider> _logger;

    /// <inheritdoc />
    public HrisProviderType ProviderType => HrisProviderType.BambooHr;

    public BambooHrProvider(
        GatekeeperDbContext db,
        IPasswordHasher passwordHasher,
        IEventPublisher eventPublisher,
        IHttpClientFactory httpClientFactory,
        ILogger<BambooHrProvider> logger)
    {
        _db = db;
        _passwordHasher = passwordHasher;
        _eventPublisher = eventPublisher;
        _httpClientFactory = httpClientFactory;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<HrisSyncResult> SyncUsersAsync(HrisIntegrationConfig config, CancellationToken ct)
    {
        var sw = System.Diagnostics.Stopwatch.StartNew();
        var errors = new List<string>();
        int created = 0, updated = 0, deactivated = 0;

        try
        {
            var client = CreateHttpClient(config);
            var response = await client.GetAsync(
                $"/api/gateway.php/{config.Subdomain}/v1/employees/directory", ct);

            if (!response.IsSuccessStatusCode)
            {
                errors.Add($"BambooHR API returned {response.StatusCode}");
                return new HrisSyncResult(false, Errors: errors, Duration: sw.Elapsed);
            }

            using var json = await JsonDocument.ParseAsync(
                await response.Content.ReadAsStreamAsync(ct), cancellationToken: ct);

            if (!json.RootElement.TryGetProperty("employees", out var employees))
            {
                errors.Add("BambooHR response missing 'employees' field");
                return new HrisSyncResult(false, Errors: errors, Duration: sw.Elapsed);
            }

            foreach (var emp in employees.EnumerateArray())
            {
                try
                {
                    var email = emp.TryGetProperty("workEmail", out var e) ? e.GetString() : null;
                    var displayName = emp.TryGetProperty("displayName", out var d) ? d.GetString() : null;
                    var status = emp.TryGetProperty("status", out var s) ? s.GetString() : null;

                    if (string.IsNullOrEmpty(email)) continue;

                    var existingUser = await _db.Set<User>()
                        .FirstOrDefaultAsync(u => u.Email == email && u.TenantId == config.TenantId, ct);

                    if (existingUser is null)
                    {
                        var newUser = new User
                        {
                            Id = Guid.NewGuid(),
                            TenantId = config.TenantId,
                            Username = email.Split('@')[0],
                            Email = email,
                            DisplayName = displayName ?? email,
                            Status = status?.Equals("Active", StringComparison.OrdinalIgnoreCase) == true
                                ? UserStatus.Active : UserStatus.Inactive,
                            CreatedAt = DateTimeOffset.UtcNow
                        };
                        _db.Set<User>().Add(newUser);
                        created++;
                    }
                    else
                    {
                        if (!string.IsNullOrEmpty(displayName))
                            existingUser.DisplayName = displayName;

                        if (status?.Equals("Inactive", StringComparison.OrdinalIgnoreCase) == true
                            && existingUser.Status == UserStatus.Active)
                        {
                            existingUser.Status = UserStatus.Inactive;
                            deactivated++;
                        }
                        else
                        {
                            updated++;
                        }
                    }
                }
                catch (Exception ex)
                {
                    errors.Add($"Error processing employee: {ex.Message}");
                }
            }

            await _db.SaveChangesAsync(ct);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "BambooHR user sync failed");
            errors.Add($"Sync failed: {ex.Message}");
            return new HrisSyncResult(false, created, updated, deactivated, Errors: errors, Duration: sw.Elapsed);
        }

        sw.Stop();
        return new HrisSyncResult(true, created, updated, deactivated, Errors: errors.Count > 0 ? errors : null, Duration: sw.Elapsed);
    }

    /// <inheritdoc />
    public async Task<HrisSyncResult> SyncGroupsAsync(HrisIntegrationConfig config, CancellationToken ct)
    {
        var sw = System.Diagnostics.Stopwatch.StartNew();
        var errors = new List<string>();
        int groupsCreated = 0, groupsUpdated = 0;

        try
        {
            var client = CreateHttpClient(config);
            var response = await client.GetAsync(
                $"/api/gateway.php/{config.Subdomain}/v1/meta/lists/", ct);

            if (!response.IsSuccessStatusCode)
            {
                errors.Add($"BambooHR API returned {response.StatusCode}");
                return new HrisSyncResult(false, GroupsCreated: groupsCreated, Errors: errors, Duration: sw.Elapsed);
            }

            using var json = await JsonDocument.ParseAsync(
                await response.Content.ReadAsStreamAsync(ct), cancellationToken: ct);

            // BambooHR returns lists; we look for department and location lists
            foreach (var prop in json.RootElement.EnumerateObject())
            {
                if (!prop.Name.Equals("department", StringComparison.OrdinalIgnoreCase)) continue;

                foreach (var dept in prop.Value.EnumerateArray())
                {
                    var deptName = dept.TryGetProperty("name", out var n) ? n.GetString() : null;
                    if (string.IsNullOrEmpty(deptName)) continue;

                    var existingGroup = await _db.Set<Group>()
                        .FirstOrDefaultAsync(g => g.Name == deptName && g.TenantId == config.TenantId, ct);

                    if (existingGroup is null)
                    {
                        _db.Set<Group>().Add(new Group
                        {
                            Id = Guid.NewGuid(),
                            TenantId = config.TenantId,
                            Name = deptName,
                            DisplayName = deptName,
                            Description = "Synced from BambooHR",
                            CreatedAt = DateTimeOffset.UtcNow
                        });
                        groupsCreated++;
                    }
                    else
                    {
                        groupsUpdated++;
                    }
                }
            }

            await _db.SaveChangesAsync(ct);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "BambooHR group sync failed");
            errors.Add($"Group sync failed: {ex.Message}");
        }

        sw.Stop();
        return new HrisSyncResult(true, GroupsCreated: groupsCreated, GroupsUpdated: groupsUpdated,
            Errors: errors.Count > 0 ? errors : null, Duration: sw.Elapsed);
    }

    /// <inheritdoc />
    public async Task<bool> TestConnectionAsync(HrisIntegrationConfig config, CancellationToken ct)
    {
        try
        {
            var client = CreateHttpClient(config);
            var response = await client.GetAsync(
                $"/api/gateway.php/{config.Subdomain}/v1/employees/directory", ct);
            return response.IsSuccessStatusCode;
        }
        catch
        {
            return false;
        }
    }

    private HttpClient CreateHttpClient(HrisIntegrationConfig config)
    {
        var client = _httpClientFactory.CreateClient("HrisProvider");
        client.BaseAddress = new Uri(
            string.IsNullOrEmpty(config.ApiBaseUrl)
                ? $"https://api.bamboohr.com"
                : config.ApiBaseUrl);
        client.DefaultRequestHeaders.Accept.ParseAdd("application/json");
        // BambooHR uses basic auth with API key as username and 'x' as password
        var credentials = Convert.ToBase64String(
            System.Text.Encoding.UTF8.GetBytes($"{config.ApiKey}:x"));
        client.DefaultRequestHeaders.Authorization =
            new System.Net.Http.Headers.AuthenticationHeaderValue("Basic", credentials);
        return client;
    }
}
