using Gatekeeper.Infrastructure.Services;
using Microsoft.AspNetCore.Mvc;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Public system status endpoint exposing component health and uptime.
/// No authentication required — intended for status pages and monitoring.
/// </summary>
[ApiController]
[Route("api/v1/status")]
public sealed class StatusController : ControllerBase
{
    private readonly StatusPageService _statusPageService;
    private readonly ILogger<StatusController> _logger;

    /// <summary>
    /// Initializes a new instance of <see cref="StatusController"/>.
    /// </summary>
    public StatusController(
        StatusPageService statusPageService,
        ILogger<StatusController> logger)
    {
        _statusPageService = statusPageService;
        _logger = logger;
    }

    /// <summary>
    /// Returns the current system status including component health and uptime percentage.
    /// </summary>
    [HttpGet]
    public async Task<IActionResult> GetStatus(CancellationToken ct)
    {
        SystemStatus status = await _statusPageService.GetStatusAsync(ct);

        int httpStatus = status.OverallStatus switch
        {
            ComponentStatus.Operational => 200,
            ComponentStatus.Degraded => 200,
            ComponentStatus.Down => 503,
            _ => 200
        };

        return StatusCode(httpStatus, new
        {
            status = status.OverallStatus.ToString().ToLowerInvariant(),
            uptime_percentage = status.UptimePercentage,
            generated_at = status.GeneratedAt,
            components = status.Components.Select(c => new
            {
                name = c.Name,
                status = c.Status.ToString().ToLowerInvariant(),
                message = c.Message,
                checked_at = c.CheckedAt
            })
        });
    }
}
