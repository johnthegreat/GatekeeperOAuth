using System.Text.Json;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Server.Attributes;
using Microsoft.AspNetCore.Mvc;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Admin endpoints for triggering data migrations from external identity providers
/// (Keycloak, Auth0, Cognito, or custom formats) into the Gatekeeper user store.
/// </summary>
[FeatureGate(FeatureGateKeys.Migration)]
[ApiController]
[Route("api/v1/admin/migrate")]
public sealed class AdminMigrationController : ControllerBase
{
    private readonly IEnumerable<IMigrationImporter> _importers;
    private readonly ITenantProvider _tenantProvider;

    /// <summary>
    /// Initializes a new instance of <see cref="AdminMigrationController"/>.
    /// </summary>
    public AdminMigrationController(
        IEnumerable<IMigrationImporter> importers,
        ITenantProvider tenantProvider)
    {
        _importers = importers;
        _tenantProvider = tenantProvider;
    }

    /// <summary>
    /// Validates import data without writing to the database (dry-run).
    /// Returns a <see cref="MigrationReport"/> with counts and warnings.
    /// </summary>
    [HttpPost("validate")]
    public async Task<IActionResult> Validate(
        [FromQuery] string sourceType,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(sourceType))
            return BadRequest(ProblemDetailsFor("source_type query parameter is required."));

        if (!TryParseSourceType(sourceType, out MigrationSourceType parsed))
            return BadRequest(ProblemDetailsFor($"Unsupported source type: '{sourceType}'. Supported: keycloak, auth0, cognito, custom."));

        IMigrationImporter? importer = FindImporter(parsed);
        if (importer is null)
            return BadRequest(ProblemDetailsFor($"No importer registered for source type '{sourceType}'."));

        if (Request.Body is null || Request.ContentLength is 0)
            return BadRequest(ProblemDetailsFor("Request body with import data is required."));

        var options = new MigrationOptions
        {
            SourceType = sourceType.ToLowerInvariant(),
            DryRun = true
        };

        MigrationReport report = await importer.ValidateAsync(Request.Body, options, ct);
        return Ok(report);
    }

    /// <summary>
    /// Executes a full migration. Accepts the import data as the request body
    /// and migration options as query parameters.
    /// </summary>
    [HttpPost]
    public async Task<IActionResult> Import(
        [FromQuery] string sourceType,
        [FromQuery] bool dryRun = false,
        [FromQuery] string conflictResolution = "skip",
        [FromQuery] int batchSize = 100,
        [FromQuery] bool importUsers = true,
        [FromQuery] bool importClients = true,
        [FromQuery] bool importRoles = true,
        [FromQuery] bool importIdentityProviders = true,
        CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(sourceType))
            return BadRequest(ProblemDetailsFor("source_type query parameter is required."));

        if (!TryParseSourceType(sourceType, out MigrationSourceType parsed))
            return BadRequest(ProblemDetailsFor($"Unsupported source type: '{sourceType}'. Supported: keycloak, auth0, cognito, custom."));

        IMigrationImporter? importer = FindImporter(parsed);
        if (importer is null)
            return BadRequest(ProblemDetailsFor($"No importer registered for source type '{sourceType}'."));

        if (Request.Body is null || Request.ContentLength is 0)
            return BadRequest(ProblemDetailsFor("Request body with import data is required."));

        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        var options = new MigrationOptions
        {
            SourceType = sourceType.ToLowerInvariant(),
            DryRun = dryRun,
            ConflictResolution = conflictResolution.ToLowerInvariant(),
            BatchSize = Math.Clamp(batchSize, 1, 10000),
            ImportUsers = importUsers,
            ImportClients = importClients,
            ImportRoles = importRoles,
            ImportIdentityProviders = importIdentityProviders
        };

        MigrationReport report = await importer.ImportAllAsync(
            Request.Body, options, tenantId, ct);

        return Ok(report);
    }

    /// <summary>
    /// Lists the available migration source types that have registered importers.
    /// </summary>
    [HttpGet("sources")]
    public IActionResult ListSources()
    {
        var sources = _importers.Select(i => new
        {
            source_type = i.SourceType.ToString().ToLowerInvariant(),
            display_name = i.SourceType.ToString()
        });

        return Ok(sources);
    }

    // ── Helpers ──────────────────────────────────────────────────────

    private IMigrationImporter? FindImporter(MigrationSourceType sourceType)
    {
        return _importers.FirstOrDefault(i => i.SourceType == sourceType);
    }

    private static bool TryParseSourceType(string value, out MigrationSourceType result)
    {
        return Enum.TryParse(value, ignoreCase: true, out result);
    }

    private static object ProblemDetailsFor(string detail) => new
    {
        type = "https://tools.ietf.org/html/rfc7807",
        title = "An error occurred",
        detail
    };
}
