using Gatekeeper.Infrastructure.Persistence;
using Microsoft.AspNetCore.Mvc;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Health check endpoints for container orchestration (Kubernetes, Docker, etc.).
/// These endpoints are public — not protected by AdminApiKeyMiddleware
/// (which only applies to /api/ routes).
/// </summary>
[ApiController]
[Route("health")]
public sealed class HealthController : ControllerBase
{
    /// <summary>
    /// Liveness probe — always returns 200 if the process is running.
    /// </summary>
    [HttpGet("live")]
    public IActionResult Live()
    {
        return Ok(new { status = "healthy" });
    }

    /// <summary>
    /// Readiness probe — returns 200 only if all critical dependencies are reachable.
    /// Currently checks: PostgreSQL connectivity.
    /// </summary>
    [HttpGet("ready")]
    public async Task<IActionResult> Ready(
        [FromServices] GatekeeperDbContext db,
        CancellationToken ct)
    {
        var checks = new Dictionary<string, string>();

        try
        {
            bool canConnect = await db.Database.CanConnectAsync(ct);
            checks["database"] = canConnect ? "healthy" : "unhealthy";
        }
        catch
        {
            checks["database"] = "unhealthy";
        }

        bool allHealthy = checks.Values.All(v => v == "healthy");

        if (!allHealthy)
            return StatusCode(503, new { status = "unhealthy", checks });

        return Ok(new { status = "healthy", checks });
    }
}
