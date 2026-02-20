using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Admin API for user management.
/// </summary>
[ApiController]
[Route("api/v1/users")]
public sealed class AdminUsersController : ControllerBase
{
    private readonly IUserService _userService;
    private readonly ITenantProvider _tenantProvider;
    private readonly GatekeeperDbContext _db;

    public AdminUsersController(
        IUserService userService,
        ITenantProvider tenantProvider,
        GatekeeperDbContext db)
    {
        _userService = userService;
        _tenantProvider = tenantProvider;
        _db = db;
    }

    /// <summary>Lists users with pagination.</summary>
    [HttpGet]
    public async Task<IActionResult> List(
        [FromQuery] int page = 1,
        [FromQuery] int pageSize = 25,
        CancellationToken ct = default)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        IReadOnlyList<User> users = await _userService.ListAsync(tenantId, page, pageSize, ct);
        return Ok(users.Select(MapToResponse));
    }

    /// <summary>Gets a user by ID.</summary>
    [HttpGet("{id:guid}")]
    public async Task<IActionResult> GetById(Guid id, CancellationToken ct)
    {
        User? user = await _userService.FindByIdAsync(id, ct);
        if (user is null)
            return NotFound(ProblemDetailsFor(404, "User not found."));

        return Ok(MapToResponse(user));
    }

    /// <summary>Creates a new user with an initial password.</summary>
    [HttpPost]
    public async Task<IActionResult> Create(
        [FromBody] CreateUserRequest request, CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        var user = new User
        {
            TenantId = tenantId,
            Username = request.Username,
            Email = request.Email,
            DisplayName = request.DisplayName,
            Metadata = request.Metadata
        };

        User created = await _userService.CreateAsync(user, request.Password, ct);

        return CreatedAtAction(
            nameof(GetById),
            new { id = created.Id },
            MapToResponse(created));
    }

    /// <summary>Updates an existing user.</summary>
    [HttpPut("{id:guid}")]
    public async Task<IActionResult> Update(
        Guid id, [FromBody] UpdateUserRequest request, CancellationToken ct)
    {
        User? existing = await _userService.FindByIdAsync(id, ct);
        if (existing is null)
            return NotFound(ProblemDetailsFor(404, "User not found."));

        if (request.Email is not null) existing.Email = request.Email;
        if (request.DisplayName is not null) existing.DisplayName = request.DisplayName;
        if (request.IsActive.HasValue) existing.IsActive = request.IsActive.Value;
        if (request.Status.HasValue) existing.Status = request.Status.Value;
        if (request.Metadata is not null) existing.Metadata = request.Metadata;

        User updated = await _userService.UpdateAsync(existing, ct);
        return Ok(MapToResponse(updated));
    }

    /// <summary>
    /// Exports all personal data for a user (GDPR Article 15 — Right of Access).
    /// Returns a JSON document containing user profile, sessions, consents, and audit events.
    /// </summary>
    [HttpGet("{id:guid}/export")]
    [Produces("application/json")]
    public async Task<IActionResult> ExportUserData(Guid id, CancellationToken ct)
    {
        User? user = await _db.Users
            .Include(u => u.Credentials)
            .FirstOrDefaultAsync(u => u.Id == id, ct);

        if (user is null)
            return NotFound(ProblemDetailsFor(404, "User not found."));

        List<Session> sessions = await _db.Sessions
            .Where(s => s.UserId == id)
            .OrderByDescending(s => s.CreatedAt)
            .ToListAsync(ct);

        List<Consent> consents = await _db.Consents
            .Include(c => c.Client)
            .Where(c => c.UserId == id)
            .OrderByDescending(c => c.CreatedAt)
            .ToListAsync(ct);

        List<AuditEvent> auditEvents = await _db.AuditEvents
            .Where(a => a.ActorId == id.ToString())
            .OrderByDescending(a => a.CreatedAt)
            .Take(1000)
            .ToListAsync(ct);

        var export = new
        {
            exported_at = DateTimeOffset.UtcNow,
            user = new
            {
                id = user.Id,
                username = user.Username,
                email = user.Email,
                email_verified = user.EmailVerified,
                display_name = user.DisplayName,
                status = user.Status.ToString(),
                is_active = user.IsActive,
                created_at = user.CreatedAt,
                updated_at = user.UpdatedAt,
                last_login_at = user.LastLoginAt
            },
            sessions = sessions.Select(s => new
            {
                id = s.Id,
                user_agent = s.UserAgent,
                ip_address = s.IpAddress,
                is_active = s.IsActive,
                created_at = s.CreatedAt,
                expires_at = s.ExpiresAt
            }).ToList(),
            consents = consents.Select(c => new
            {
                client_id = c.Client.ClientId,
                client_name = c.Client.ClientName,
                scopes = c.GrantedScopes,
                granted_at = c.CreatedAt
            }).ToList(),
            auditEvents = auditEvents.Select(ae => new
            {
                event_type = ae.EventType.ToString(),
                target_type = ae.TargetType,
                target_id = ae.TargetId,
                timestamp = ae.CreatedAt,
                ip_address = ae.IpAddress
            }).ToList()
        };

        return Ok(export);
    }

    /// <summary>Deletes a user.</summary>
    [HttpDelete("{id:guid}")]
    public async Task<IActionResult> Delete(Guid id, CancellationToken ct)
    {
        User? existing = await _userService.FindByIdAsync(id, ct);
        if (existing is null)
            return NotFound(ProblemDetailsFor(404, "User not found."));

        await _userService.DeleteAsync(id, ct);
        return NoContent();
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
        u.FailedLoginCount,
        u.LockedUntil,
        u.CreatedAt,
        u.UpdatedAt
    };

    private static object ProblemDetailsFor(int status, string detail) => new
    {
        type = $"https://httpstatuses.com/{status}",
        title = status == 404 ? "Not Found" : "Error",
        status,
        detail
    };
}

/// <summary>Request DTO for creating a user.</summary>
public sealed record CreateUserRequest
{
    public string Username { get; init; } = string.Empty;
    public string Email { get; init; } = string.Empty;
    public string Password { get; init; } = string.Empty;
    public string? DisplayName { get; init; }
    public string? Metadata { get; init; }
}

/// <summary>Request DTO for updating a user.</summary>
public sealed record UpdateUserRequest
{
    public string? Email { get; init; }
    public string? DisplayName { get; init; }
    public bool? IsActive { get; init; }
    public UserStatus? Status { get; init; }
    public string? Metadata { get; init; }
}
