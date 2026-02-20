using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Configuration;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Admin API for user migration and inactive user detection.
/// </summary>
[ApiController]
[Route("api/v1/admin/users")]
public sealed class AdminUserMigrationController : ControllerBase
{
    private readonly IInactiveUserDetectionService _inactiveUserDetectionService;
    private readonly IUserMigrationService _userMigrationService;
    private readonly InactiveUserOptions _inactiveUserOptions;
    private readonly ILogger<AdminUserMigrationController> _logger;

    /// <summary>
    /// Initialises a new instance of <see cref="AdminUserMigrationController"/>.
    /// </summary>
    public AdminUserMigrationController(
        IInactiveUserDetectionService inactiveUserDetectionService,
        IUserMigrationService userMigrationService,
        IOptions<InactiveUserOptions> inactiveUserOptions,
        ILogger<AdminUserMigrationController> logger)
    {
        _inactiveUserDetectionService = inactiveUserDetectionService;
        _userMigrationService = userMigrationService;
        _inactiveUserOptions = inactiveUserOptions.Value;
        _logger = logger;
    }

    /// <summary>
    /// Lists inactive users who have not logged in within the specified threshold.
    /// Users who have never logged in are included.
    /// </summary>
    /// <param name="thresholdDays">
    /// Number of days of inactivity. Defaults to the configured <c>DefaultThresholdDays</c> (90).
    /// </param>
    /// <param name="page">One-based page number. Default: 1.</param>
    /// <param name="pageSize">Number of records per page (1–100). Default: 20.</param>
    /// <param name="ct">Cancellation token.</param>
    [HttpGet("inactive")]
    [Produces("application/json")]
    public async Task<IActionResult> ListInactiveUsers(
        [FromQuery] int? thresholdDays = null,
        [FromQuery] int page = 1,
        [FromQuery] int pageSize = 20,
        CancellationToken ct = default)
    {
        int threshold = thresholdDays ?? _inactiveUserOptions.DefaultThresholdDays;

        if (threshold < 1)
        {
            return BadRequest(ProblemDetailsFor(400,
                "thresholdDays must be at least 1."));
        }

        if (page < 1)
        {
            return BadRequest(ProblemDetailsFor(400,
                "page must be at least 1."));
        }

        pageSize = Math.Clamp(pageSize, 1, 100);

        List<User> inactiveUsers = await _inactiveUserDetectionService
            .GetInactiveUsersAsync(threshold, page, pageSize, ct);

        int totalCount = await _inactiveUserDetectionService
            .CountInactiveUsersAsync(threshold, ct);

        return Ok(new
        {
            threshold_days = threshold,
            page,
            page_size = pageSize,
            total_count = totalCount,
            users = inactiveUsers.Select(MapToResponse)
        });
    }

    /// <summary>
    /// Imports users from a JSON file upload via multipart form data.
    /// </summary>
    /// <param name="file">The uploaded JSON file containing an array of user objects.</param>
    /// <param name="ct">Cancellation token.</param>
    [HttpPost("migrate/json")]
    public async Task<IActionResult> ImportFromJson(
        IFormFile? file,
        CancellationToken ct = default)
    {
        if (file is null || file.Length == 0)
        {
            return BadRequest(ProblemDetailsFor(400,
                "A non-empty JSON file must be provided in the multipart form."));
        }

        await using Stream stream = file.OpenReadStream();
        int imported = await _userMigrationService.ImportUsersFromJsonAsync(stream, ct);

        return Ok(new
        {
            imported_count = imported,
            format = "json"
        });
    }

    /// <summary>
    /// Imports users from a CSV file upload via multipart form data.
    /// </summary>
    /// <param name="file">The uploaded CSV file with header row.</param>
    /// <param name="ct">Cancellation token.</param>
    [HttpPost("migrate/csv")]
    public async Task<IActionResult> ImportFromCsv(
        IFormFile? file,
        CancellationToken ct = default)
    {
        if (file is null || file.Length == 0)
        {
            return BadRequest(ProblemDetailsFor(400,
                "A non-empty CSV file must be provided in the multipart form."));
        }

        await using Stream stream = file.OpenReadStream();
        int imported = await _userMigrationService.ImportUsersFromCsvAsync(stream, ct);

        return Ok(new
        {
            imported_count = imported,
            format = "csv"
        });
    }

    // ── Helpers ────────────────────────────────────────────────────

    private static object MapToResponse(User u) => new
    {
        u.Id,
        u.Username,
        u.Email,
        u.EmailVerified,
        u.DisplayName,
        Status = u.Status.ToString(),
        u.IsActive,
        u.LastLoginAt,
        u.CreatedAt,
        u.UpdatedAt
    };

    private static object ProblemDetailsFor(int status, string detail) => new
    {
        type = $"https://httpstatuses.com/{status}",
        title = status switch
        {
            400 => "Bad Request",
            404 => "Not Found",
            _ => "Error"
        },
        status,
        detail
    };
}
