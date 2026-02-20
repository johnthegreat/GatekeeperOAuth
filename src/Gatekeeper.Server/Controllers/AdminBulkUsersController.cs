using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models.Dtos;
using Microsoft.AspNetCore.Mvc;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Admin API for bulk user export operations.
/// Exports stream user records without any sensitive credential material.
/// </summary>
[ApiController]
[Route("api/v1/admin/users")]
public sealed class AdminBulkUsersController : ControllerBase
{
    private readonly IBulkUserService _bulkUserService;
    private readonly ILogger<AdminBulkUsersController> _logger;

    /// <summary>
    /// Initialises a new instance of <see cref="AdminBulkUsersController"/>.
    /// </summary>
    public AdminBulkUsersController(
        IBulkUserService bulkUserService,
        ILogger<AdminBulkUsersController> logger)
    {
        _bulkUserService = bulkUserService;
        _logger = logger;
    }

    /// <summary>
    /// Exports users as a CSV or JSON download.
    /// The response is streamed for memory efficiency on large tenants.
    /// Password hashes and other secrets are never included in the export.
    /// </summary>
    /// <remarks>
    /// Cursor-based pagination: the response includes a <c>next_cursor</c> value
    /// (in the CSV trailer row or JSON envelope). Pass that value as the
    /// <paramref name="cursor"/> query parameter on the next call to fetch the
    /// subsequent page.
    /// </remarks>
    /// <param name="format">Output format: <c>csv</c> (default) or <c>json</c>.</param>
    /// <param name="cursor">Opaque pagination cursor from a previous response.</param>
    /// <param name="pageSize">Maximum records per page (1–1000, default 100).</param>
    /// <param name="ct">Cancellation token.</param>
    [HttpGet("export")]
    public async Task<IActionResult> Export(
        [FromQuery] string format = "csv",
        [FromQuery] string? cursor = null,
        [FromQuery] int pageSize = 100,
        CancellationToken ct = default)
    {
        if (!BulkValidation.IsValidFormat(format))
        {
            return BadRequest(BulkValidation.ProblemDetailsFor(400,
                "Invalid format. Supported values are 'csv' and 'json'."));
        }

        Stream stream = await _bulkUserService.ExportUsersAsync(format, cursor, pageSize, ct);

        bool isCsv = format.Equals("csv", StringComparison.OrdinalIgnoreCase);
        string contentType = isCsv ? "text/csv" : "application/json";
        string fileName = isCsv ? "users-export.csv" : "users-export.json";

        Response.Headers.Append("Content-Disposition",
            $"attachment; filename=\"{fileName}\"");

        return File(stream, contentType);
    }

    /// <summary>
    /// Imports users from a multipart-form CSV or JSON file.
    /// Returns a per-row success/failure report.
    /// </summary>
    /// <remarks>
    /// Set <paramref name="dryRun"/> to <c>true</c> to validate the payload without
    /// persisting any data. The result will reflect exactly what would have been imported.
    ///
    /// <para>Hash algorithm values:</para>
    /// <list type="bullet">
    ///   <item><c>plaintext</c> — the <c>password_hash</c> column contains raw passwords hashed with Argon2id.</item>
    ///   <item><c>argon2id</c> — pre-hashed Argon2id values (must start with <c>$argon2id$</c>).</item>
    ///   <item><c>bcrypt</c> — pre-hashed bcrypt values (must start with <c>$2</c>).</item>
    /// </list>
    /// </remarks>
    /// <param name="file">Uploaded CSV or JSON file.</param>
    /// <param name="format">Input format: <c>csv</c> (default) or <c>json</c>.</param>
    /// <param name="hashAlgorithm">Declared hash algorithm of the <c>password_hash</c> field.</param>
    /// <param name="dryRun">
    /// When <c>true</c>, validate everything but do not persist any records.
    /// </param>
    /// <param name="ct">Cancellation token.</param>
    [HttpPost("import")]
    public async Task<IActionResult> Import(
        IFormFile? file,
        [FromQuery] string format = "csv",
        [FromQuery] string hashAlgorithm = "plaintext",
        [FromQuery] bool dryRun = false,
        CancellationToken ct = default)
    {
        if (file is null || file.Length == 0)
        {
            return BadRequest(BulkValidation.ProblemDetailsFor(400,
                "A non-empty file must be provided in the multipart form."));
        }

        if (!BulkValidation.IsValidFormat(format))
        {
            return BadRequest(BulkValidation.ProblemDetailsFor(400,
                "Invalid format. Supported values are 'csv' and 'json'."));
        }

        if (!BulkValidation.IsValidHashAlgorithm(hashAlgorithm))
        {
            return BadRequest(BulkValidation.ProblemDetailsFor(400,
                "Invalid hashAlgorithm. Supported values are 'plaintext', 'argon2id', and 'bcrypt'."));
        }

        await using Stream stream = file.OpenReadStream();

        BulkImportResult result = await _bulkUserService.ImportUsersAsync(
            stream, format, hashAlgorithm, dryRun, ct);

        return Ok(result);
    }
}

/// <summary>
/// Admin API for retrieving bulk job status.
/// Provides a status polling endpoint for future asynchronous bulk operations.
/// </summary>
[ApiController]
[Route("api/v1/admin/exports")]
public sealed class AdminBulkJobStatusController : ControllerBase
{
    private readonly IBulkUserService _bulkUserService;

    /// <summary>
    /// Initialises a new instance of <see cref="AdminBulkJobStatusController"/>.
    /// </summary>
    public AdminBulkJobStatusController(IBulkUserService bulkUserService)
    {
        _bulkUserService = bulkUserService;
    }

    /// <summary>
    /// Retrieves the status of a bulk export or import job.
    /// Synchronous imports return 404 as no job record is created.
    /// This endpoint is reserved for future asynchronous job support.
    /// </summary>
    /// <param name="jobId">The job identifier returned when the operation was started.</param>
    /// <param name="ct">Cancellation token.</param>
    [HttpGet("{jobId:guid}/status")]
    public async Task<IActionResult> GetStatus(Guid jobId, CancellationToken ct)
    {
        BulkJobStatus? status = await _bulkUserService.GetJobStatusAsync(jobId, ct);

        if (status is null)
        {
            return NotFound(BulkValidation.ProblemDetailsFor(404,
                $"No bulk job with id '{jobId}' was found."));
        }

        return Ok(status);
    }
}

/// <summary>
/// Internal validation helpers shared across bulk user controllers.
/// </summary>
internal static class BulkValidation
{
    /// <summary>Returns <see langword="true"/> when <paramref name="format"/> is <c>csv</c> or <c>json</c>.</summary>
    internal static bool IsValidFormat(string format) =>
        format.Equals("csv", StringComparison.OrdinalIgnoreCase) ||
        format.Equals("json", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Returns <see langword="true"/> when <paramref name="algo"/> is a supported
    /// password hash algorithm declaration (<c>plaintext</c>, <c>argon2id</c>, <c>bcrypt</c>).
    /// </summary>
    internal static bool IsValidHashAlgorithm(string algo) =>
        algo.Equals("plaintext", StringComparison.OrdinalIgnoreCase) ||
        algo.Equals("argon2id", StringComparison.OrdinalIgnoreCase) ||
        algo.Equals("bcrypt", StringComparison.OrdinalIgnoreCase);

    /// <summary>Builds an RFC 7807 Problem Details object for the given status code and message.</summary>
    internal static object ProblemDetailsFor(int statusCode, string detail) => new
    {
        type = $"https://httpstatuses.com/{statusCode}",
        title = statusCode switch
        {
            400 => "Bad Request",
            404 => "Not Found",
            _ => "Error"
        },
        status = statusCode,
        detail
    };
}
