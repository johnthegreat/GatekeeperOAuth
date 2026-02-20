using System.Net.Http.Json;
using System.Text.Json;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// HRIS provider for Workday REST API.
/// Syncs worker data to Gatekeeper users and supervisory organizations to groups.
/// </summary>
public sealed class WorkdayProvider : IHrisProvider
{
    private readonly GatekeeperDbContext _db;
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly ILogger<WorkdayProvider> _logger;

    /// <inheritdoc />
    public HrisProviderType ProviderType => HrisProviderType.Workday;

    public WorkdayProvider(
        GatekeeperDbContext db,
        IHttpClientFactory httpClientFactory,
        ILogger<WorkdayProvider> logger)
    {
        _db = db;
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
                $"/ccx/api/v1/{config.Subdomain}/workers", ct);

            if (!response.IsSuccessStatusCode)
            {
                errors.Add($"Workday API returned {response.StatusCode}");
                return new HrisSyncResult(false, Errors: errors, Duration: sw.Elapsed);
            }

            using var json = await JsonDocument.ParseAsync(
                await response.Content.ReadAsStreamAsync(ct), cancellationToken: ct);

            var workers = json.RootElement.TryGetProperty("data", out var data)
                ? data : json.RootElement;

            foreach (var worker in workers.EnumerateArray())
            {
                try
                {
                    var email = worker.TryGetProperty("primaryWorkEmail", out var e) ? e.GetString() : null;
                    var displayName = worker.TryGetProperty("legalName", out var d) ? d.GetString() : null;
                    var active = worker.TryGetProperty("active", out var a) && a.GetBoolean();

                    if (string.IsNullOrEmpty(email)) continue;

                    var existingUser = await _db.Set<User>()
                        .FirstOrDefaultAsync(u => u.Email == email && u.TenantId == config.TenantId, ct);

                    if (existingUser is null)
                    {
                        _db.Set<User>().Add(new User
                        {
                            Id = Guid.NewGuid(),
                            TenantId = config.TenantId,
                            Username = email.Split('@')[0],
                            Email = email,
                            DisplayName = displayName ?? email,
                            Status = active ? UserStatus.Active : UserStatus.Inactive,
                            CreatedAt = DateTimeOffset.UtcNow
                        });
                        created++;
                    }
                    else
                    {
                        if (!string.IsNullOrEmpty(displayName))
                            existingUser.DisplayName = displayName;

                        if (!active && existingUser.Status == UserStatus.Active)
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
                    errors.Add($"Error processing worker: {ex.Message}");
                }
            }

            await _db.SaveChangesAsync(ct);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Workday user sync failed");
            errors.Add($"Sync failed: {ex.Message}");
        }

        sw.Stop();
        return new HrisSyncResult(true, created, updated, deactivated,
            Errors: errors.Count > 0 ? errors : null, Duration: sw.Elapsed);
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
                $"/ccx/api/v1/{config.Subdomain}/supervisoryOrganizations", ct);

            if (!response.IsSuccessStatusCode)
            {
                errors.Add($"Workday API returned {response.StatusCode}");
                return new HrisSyncResult(false, GroupsCreated: groupsCreated, Errors: errors, Duration: sw.Elapsed);
            }

            using var json = await JsonDocument.ParseAsync(
                await response.Content.ReadAsStreamAsync(ct), cancellationToken: ct);

            var orgs = json.RootElement.TryGetProperty("data", out var data)
                ? data : json.RootElement;

            foreach (var org in orgs.EnumerateArray())
            {
                var orgName = org.TryGetProperty("name", out var n) ? n.GetString() : null;
                if (string.IsNullOrEmpty(orgName)) continue;

                var existingGroup = await _db.Set<Group>()
                    .FirstOrDefaultAsync(g => g.Name == orgName && g.TenantId == config.TenantId, ct);

                if (existingGroup is null)
                {
                    _db.Set<Group>().Add(new Group
                    {
                        Id = Guid.NewGuid(),
                        TenantId = config.TenantId,
                        Name = orgName,
                        DisplayName = orgName,
                        Description = "Synced from Workday",
                        CreatedAt = DateTimeOffset.UtcNow
                    });
                    groupsCreated++;
                }
                else
                {
                    groupsUpdated++;
                }
            }

            await _db.SaveChangesAsync(ct);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Workday group sync failed");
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
                $"/ccx/api/v1/{config.Subdomain}/workers?limit=1", ct);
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
        client.BaseAddress = new Uri(config.ApiBaseUrl);
        client.DefaultRequestHeaders.Accept.ParseAdd("application/json");
        client.DefaultRequestHeaders.Authorization =
            new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", config.ApiKey);
        return client;
    }
}
