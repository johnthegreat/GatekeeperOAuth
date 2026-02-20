using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Provides admin (GET/PUT) and public (GET) endpoints for per-client branding configuration.
/// Admin endpoints require X-Api-Key authentication (AdminApiKeyMiddleware).
/// The public GET endpoint requires no authentication and is safe to call from browsers.
/// </summary>
[ApiController]
[Route("api/v1/clients/{clientId:guid}/branding")]
public sealed class ClientBrandingController : ControllerBase
{
    private readonly GatekeeperDbContext _db;
    private readonly ILogger<ClientBrandingController> _logger;

    /// <summary>
    /// Initializes a new instance of <see cref="ClientBrandingController"/>.
    /// </summary>
    /// <param name="db">The EF Core database context.</param>
    /// <param name="logger">Structured logger.</param>
    public ClientBrandingController(
        GatekeeperDbContext db,
        ILogger<ClientBrandingController> logger)
    {
        _db = db;
        _logger = logger;
    }

    /// <summary>
    /// Returns the branding configuration for a client. No authentication required.
    /// Returns 404 if the client has no branding configured.
    /// </summary>
    /// <param name="clientId">The client's internal database ID.</param>
    /// <param name="ct">Cancellation token.</param>
    [HttpGet]
    public async Task<IActionResult> GetBranding(Guid clientId, CancellationToken ct)
    {
        ClientBranding? branding = await _db.ClientBrandings
            .AsNoTracking()
            .FirstOrDefaultAsync(b => b.ClientId == clientId, ct);

        if (branding is null)
            return NotFound(ProblemDetailsFor(404, "Branding not configured for this client."));

        return Ok(MapToDto(branding));
    }

    /// <summary>
    /// Creates or replaces the branding configuration for a client.
    /// Requires X-Api-Key admin authentication.
    /// </summary>
    /// <param name="clientId">The client's internal database ID.</param>
    /// <param name="request">The branding configuration to apply.</param>
    /// <param name="ct">Cancellation token.</param>
    [HttpPut]
    public async Task<IActionResult> UpsertBranding(
        Guid clientId,
        [FromBody] UpsertClientBrandingRequest request,
        CancellationToken ct)
    {
        bool clientExists = await _db.Clients
            .AsNoTracking()
            .AnyAsync(c => c.Id == clientId, ct);

        if (!clientExists)
            return NotFound(ProblemDetailsFor(404, "Client not found."));

        ClientBranding? existing = await _db.ClientBrandings
            .FirstOrDefaultAsync(b => b.ClientId == clientId, ct);

        if (existing is null)
        {
            existing = new ClientBranding
            {
                Id = Guid.NewGuid(),
                ClientId = clientId,
                LogoUrl = request.LogoUrl,
                PrimaryColor = request.PrimaryColor,
                ClientUri = request.ClientUri,
                PolicyUri = request.PolicyUri,
                TosUri = request.TosUri,
                ContactEmail = request.ContactEmail,
                CreatedAt = DateTime.UtcNow
            };
            _db.ClientBrandings.Add(existing);
            _logger.LogInformation(
                "Creating branding for client {ClientId}", clientId);
        }
        else
        {
            existing.LogoUrl = request.LogoUrl;
            existing.PrimaryColor = request.PrimaryColor;
            existing.ClientUri = request.ClientUri;
            existing.PolicyUri = request.PolicyUri;
            existing.TosUri = request.TosUri;
            existing.ContactEmail = request.ContactEmail;
            existing.UpdatedAt = DateTime.UtcNow;
            _logger.LogInformation(
                "Updating branding for client {ClientId}", clientId);
        }

        await _db.SaveChangesAsync(ct);

        return Ok(MapToDto(existing));
    }

    // ── Helpers ────────────────────────────────────────────────────

    private static ClientBrandingDto MapToDto(ClientBranding b) => new()
    {
        Id = b.Id,
        ClientId = b.ClientId,
        LogoUrl = b.LogoUrl,
        PrimaryColor = b.PrimaryColor,
        ClientUri = b.ClientUri,
        PolicyUri = b.PolicyUri,
        TosUri = b.TosUri,
        ContactEmail = b.ContactEmail,
        CreatedAt = b.CreatedAt,
        UpdatedAt = b.UpdatedAt
    };

    private static object ProblemDetailsFor(int status, string detail) => new
    {
        type = $"https://httpstatuses.com/{status}",
        title = status == 404 ? "Not Found" : "Error",
        status,
        detail
    };
}

/// <summary>Request DTO for creating or replacing client branding configuration.</summary>
public sealed record UpsertClientBrandingRequest
{
    /// <summary>URL pointing to the client's logo image.</summary>
    public string? LogoUrl { get; init; }

    /// <summary>Primary brand color as a CSS hex code (e.g., "#007bff").</summary>
    public string? PrimaryColor { get; init; }

    /// <summary>URL of the client's public homepage.</summary>
    public string? ClientUri { get; init; }

    /// <summary>URL of the client's privacy policy document.</summary>
    public string? PolicyUri { get; init; }

    /// <summary>URL of the client's terms of service document.</summary>
    public string? TosUri { get; init; }

    /// <summary>Contact email address for the client's support team.</summary>
    public string? ContactEmail { get; init; }
}
