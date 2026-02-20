using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Microsoft.AspNetCore.Mvc;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Admin API for managing runtime feature flags.
/// All endpoints require the <c>X-Api-Key</c> admin authentication header.
/// Errors are returned in RFC 7807 Problem Details format.
/// </summary>
[ApiController]
[Route("api/v1/feature-flags")]
public sealed class AdminFeatureFlagsController : ControllerBase
{
    private readonly IFeatureFlagService _featureFlagService;
    private readonly IConfigReloadService _configReloadService;
    private readonly ITenantProvider _tenantProvider;

    /// <summary>
    /// Initializes a new instance of <see cref="AdminFeatureFlagsController"/>.
    /// </summary>
    public AdminFeatureFlagsController(
        IFeatureFlagService featureFlagService,
        IConfigReloadService configReloadService,
        ITenantProvider tenantProvider)
    {
        _featureFlagService = featureFlagService;
        _configReloadService = configReloadService;
        _tenantProvider = tenantProvider;
    }

    // ── GET /api/v1/feature-flags ──────────────────────────────────

    /// <summary>Returns all registered feature flags across all tenants and global scope.</summary>
    [HttpGet]
    public async Task<IActionResult> GetAll(CancellationToken ct)
    {
        IReadOnlyList<FeatureFlag> flags = await _featureFlagService.GetAllAsync(ct);
        return Ok(flags.Select(MapToResponse));
    }

    // ── GET /api/v1/feature-flags/{key} ───────────────────────────

    /// <summary>Returns a single feature flag by its string key.</summary>
    /// <param name="key">The flag key (e.g., "webauthn.enabled").</param>
    [HttpGet("{key}")]
    public async Task<IActionResult> GetByKey(string key, CancellationToken ct)
    {
        FeatureFlag? flag = await _featureFlagService.GetAsync(key, ct);
        if (flag is null)
            return NotFound(ProblemDetailsFor(404, $"Feature flag '{key}' not found."));
        return Ok(MapToResponse(flag));
    }

    // ── POST /api/v1/feature-flags ────────────────────────────────

    /// <summary>Creates a new feature flag.</summary>
    [HttpPost]
    public async Task<IActionResult> Create(
        [FromBody] CreateFeatureFlagRequest request,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(request.Key))
            return BadRequest(ProblemDetailsFor(400, "Key is required."));

        if (request.RolloutPercentage.HasValue &&
            (request.RolloutPercentage.Value < 0 || request.RolloutPercentage.Value > 100))
        {
            return BadRequest(ProblemDetailsFor(400, "RolloutPercentage must be between 0 and 100."));
        }

        var flag = new FeatureFlag
        {
            Key = request.Key.Trim().ToLowerInvariant(),
            IsEnabled = request.IsEnabled,
            TenantId = request.TenantId,
            RolloutPercentage = request.RolloutPercentage,
            Description = request.Description
        };

        try
        {
            FeatureFlag created = await _featureFlagService.CreateAsync(flag, ct);
            return CreatedAtAction(
                nameof(GetByKey),
                new { key = created.Key },
                MapToResponse(created));
        }
        catch (Exception ex) when (ex.Message.Contains("duplicate") || ex.Message.Contains("UNIQUE"))
        {
            return Conflict(ProblemDetailsFor(409, $"A feature flag with key '{request.Key}' already exists."));
        }
    }

    // ── PUT /api/v1/feature-flags/{key} ───────────────────────────

    /// <summary>Updates an existing feature flag identified by its key.</summary>
    /// <param name="key">The flag key to update.</param>
    [HttpPut("{key}")]
    public async Task<IActionResult> Update(
        string key,
        [FromBody] UpdateFeatureFlagRequest request,
        CancellationToken ct)
    {
        FeatureFlag? existing = await _featureFlagService.GetAsync(key, ct);
        if (existing is null)
            return NotFound(ProblemDetailsFor(404, $"Feature flag '{key}' not found."));

        if (request.RolloutPercentage.HasValue &&
            (request.RolloutPercentage.Value < 0 || request.RolloutPercentage.Value > 100))
        {
            return BadRequest(ProblemDetailsFor(400, "RolloutPercentage must be between 0 and 100."));
        }

        if (request.IsEnabled.HasValue)
            existing.IsEnabled = request.IsEnabled.Value;

        if (request.RolloutPercentage is not null)
            existing.RolloutPercentage = request.RolloutPercentage == -1 ? null : request.RolloutPercentage;

        if (request.Description is not null)
            existing.Description = request.Description;

        FeatureFlag updated = await _featureFlagService.UpdateAsync(existing, ct);
        return Ok(MapToResponse(updated));
    }

    // ── DELETE /api/v1/feature-flags/{key} ────────────────────────

    /// <summary>Deletes the feature flag identified by its key.</summary>
    /// <param name="key">The flag key to delete.</param>
    [HttpDelete("{key}")]
    public async Task<IActionResult> Delete(string key, CancellationToken ct)
    {
        try
        {
            await _featureFlagService.DeleteAsync(key, ct);
            return NoContent();
        }
        catch (InvalidOperationException ex) when (ex.Message.Contains("not found"))
        {
            return NotFound(ProblemDetailsFor(404, ex.Message));
        }
    }

    // ── POST /api/v1/feature-flags/config/reload ──────────────────

    /// <summary>
    /// Triggers a hot configuration reload: clears in-process caches (including the
    /// feature-flag cache) and raises a <c>ConfigurationChanged</c> domain event.
    /// Returns 200 OK with a confirmation message on success.
    /// </summary>
    [HttpPost("config/reload")]
    public async Task<IActionResult> ReloadConfig(CancellationToken ct)
    {
        await _configReloadService.ReloadAsync(ct);
        return Ok(new { message = "Configuration reload completed.", timestamp = DateTimeOffset.UtcNow });
    }

    // ── Helpers ────────────────────────────────────────────────────

    private static object MapToResponse(FeatureFlag f) => new
    {
        f.Id,
        f.Key,
        f.IsEnabled,
        f.TenantId,
        f.RolloutPercentage,
        f.Description,
        f.CreatedAt,
        f.UpdatedAt
    };

    private static object ProblemDetailsFor(int status, string detail) => new
    {
        type = $"https://httpstatuses.com/{status}",
        title = status switch
        {
            400 => "Bad Request",
            404 => "Not Found",
            409 => "Conflict",
            _ => "Error"
        },
        status,
        detail
    };
}

/// <summary>Request DTO for creating a feature flag.</summary>
public sealed record CreateFeatureFlagRequest
{
    /// <summary>Unique string key for the flag (e.g., "webauthn.enabled").</summary>
    public string Key { get; init; } = string.Empty;

    /// <summary>Whether the flag is enabled on creation.</summary>
    public bool IsEnabled { get; init; }

    /// <summary>Tenant scoping. Null = global flag.</summary>
    public Guid? TenantId { get; init; }

    /// <summary>Optional gradual rollout percentage (0–100). Null = no rollout gating.</summary>
    public int? RolloutPercentage { get; init; }

    /// <summary>Optional description of what enabling this flag affects.</summary>
    public string? Description { get; init; }
}

/// <summary>Request DTO for updating a feature flag. All fields are optional.</summary>
public sealed record UpdateFeatureFlagRequest
{
    /// <summary>New enabled state. Null = no change.</summary>
    public bool? IsEnabled { get; init; }

    /// <summary>
    /// New rollout percentage. Null = no change. Pass -1 to clear rollout gating.
    /// Valid range: 0–100.
    /// </summary>
    public int? RolloutPercentage { get; init; }

    /// <summary>New description. Null = no change.</summary>
    public string? Description { get; init; }
}
