using System.Security.Cryptography;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Admin API for managing webhook/hook definitions, testing hooks,
/// and viewing execution logs. Errors use RFC 7807 Problem Details format.
/// </summary>
[ApiController]
[Route("api/v1/hooks")]
public sealed class AdminHooksController : ControllerBase
{
    private readonly GatekeeperDbContext _db;
    private readonly IHookExecutor _hookExecutor;
    private readonly ITenantProvider _tenantProvider;
    private readonly ILogger<AdminHooksController> _logger;

    /// <summary>
    /// Initializes a new instance of <see cref="AdminHooksController"/>.
    /// </summary>
    public AdminHooksController(
        GatekeeperDbContext db,
        IHookExecutor hookExecutor,
        ITenantProvider tenantProvider,
        ILogger<AdminHooksController> logger)
    {
        _db = db;
        _hookExecutor = hookExecutor;
        _tenantProvider = tenantProvider;
        _logger = logger;
    }

    /// <summary>Lists all hooks with optional filtering by event type and active status.</summary>
    [HttpGet]
    public async Task<IActionResult> List(
        [FromQuery] string? eventType = null,
        [FromQuery] bool? isActive = null,
        [FromQuery] int page = 1,
        [FromQuery] int pageSize = 25,
        CancellationToken ct = default)
    {
        IQueryable<HookDefinition> query = _db.HookDefinitions.AsNoTracking();

        if (!string.IsNullOrEmpty(eventType) &&
            Enum.TryParse<EventType>(eventType, ignoreCase: true, out EventType parsedEventType))
        {
            query = query.Where(h => h.EventType == parsedEventType);
        }

        if (isActive.HasValue)
        {
            query = query.Where(h => h.IsActive == isActive.Value);
        }

        List<HookDefinition> hooks = await query
            .OrderByDescending(h => h.CreatedAt)
            .Skip((page - 1) * pageSize)
            .Take(pageSize)
            .ToListAsync(ct);

        return Ok(hooks.Select(MapToResponse));
    }

    /// <summary>Gets a hook definition by ID.</summary>
    [HttpGet("{id:guid}")]
    public async Task<IActionResult> GetById(Guid id, CancellationToken ct)
    {
        HookDefinition? hook = await _db.HookDefinitions
            .AsNoTracking()
            .FirstOrDefaultAsync(h => h.Id == id, ct);

        if (hook is null)
            return NotFound(ProblemDetailsFor(404, "Hook not found."));

        return Ok(MapToResponse(hook));
    }

    /// <summary>
    /// Creates a new hook definition. Returns the HMAC signing secret once.
    /// The secret is hashed before storage and cannot be retrieved again.
    /// </summary>
    [HttpPost]
    public async Task<IActionResult> Create(
        [FromBody] CreateHookRequest request,
        CancellationToken ct)
    {
        // Validate event type
        if (!Enum.TryParse<EventType>(request.EventType, ignoreCase: true, out EventType parsedEventType))
        {
            return BadRequest(ProblemDetailsFor(400, $"Invalid event type: {request.EventType}"));
        }

        // Validate URL
        if (!Uri.TryCreate(request.Url, UriKind.Absolute, out Uri? uri) ||
            (uri.Scheme != "https" && uri.Scheme != "http"))
        {
            return BadRequest(ProblemDetailsFor(400, "URL must be a valid absolute HTTP or HTTPS URL."));
        }

        if (string.IsNullOrWhiteSpace(request.Name))
        {
            return BadRequest(ProblemDetailsFor(400, "Name is required."));
        }

        // Generate HMAC secret
        byte[] secretBytes = RandomNumberGenerator.GetBytes(32);
        string plaintextSecret = Convert.ToHexStringLower(secretBytes);
        string secretHash = ComputeSecretHash(plaintextSecret);

        Guid? tenantId = _tenantProvider.GetCurrentTenantId();

        var hook = new HookDefinition
        {
            Id = Guid.NewGuid(),
            Name = request.Name.Trim(),
            EventType = parsedEventType,
            Url = request.Url.Trim(),
            SecretHash = secretHash,
            TimeoutSeconds = Math.Clamp(request.TimeoutSeconds, 1, 60),
            MaxRetries = Math.Clamp(request.MaxRetries, 0, 10),
            IsActive = request.IsActive,
            TenantId = tenantId,
            CreatedAt = DateTime.UtcNow
        };

        _db.HookDefinitions.Add(hook);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("Created hook {HookId} ({HookName}) for event type {EventType}",
            hook.Id, hook.Name, hook.EventType);

        var response = new HookCreatedResponse
        {
            Hook = MapToResponse(hook),
            Secret = plaintextSecret,
            Message = "Store the secret securely - it will not be shown again."
        };

        return CreatedAtAction(nameof(GetById), new { id = hook.Id }, response);
    }

    /// <summary>Updates an existing hook definition.</summary>
    [HttpPut("{id:guid}")]
    public async Task<IActionResult> Update(
        Guid id,
        [FromBody] UpdateHookRequest request,
        CancellationToken ct)
    {
        HookDefinition? hook = await _db.HookDefinitions.FirstOrDefaultAsync(h => h.Id == id, ct);
        if (hook is null)
            return NotFound(ProblemDetailsFor(404, "Hook not found."));

        if (request.Name is not null)
            hook.Name = request.Name.Trim();

        if (request.EventType is not null)
        {
            if (!Enum.TryParse<EventType>(request.EventType, ignoreCase: true, out EventType parsedEventType))
                return BadRequest(ProblemDetailsFor(400, $"Invalid event type: {request.EventType}"));
            hook.EventType = parsedEventType;
        }

        if (request.Url is not null)
        {
            if (!Uri.TryCreate(request.Url, UriKind.Absolute, out Uri? uri) ||
                (uri.Scheme != "https" && uri.Scheme != "http"))
                return BadRequest(ProblemDetailsFor(400, "URL must be a valid absolute HTTP or HTTPS URL."));
            hook.Url = request.Url.Trim();
        }

        if (request.TimeoutSeconds.HasValue)
            hook.TimeoutSeconds = Math.Clamp(request.TimeoutSeconds.Value, 1, 60);

        if (request.MaxRetries.HasValue)
            hook.MaxRetries = Math.Clamp(request.MaxRetries.Value, 0, 10);

        if (request.IsActive.HasValue)
            hook.IsActive = request.IsActive.Value;

        hook.UpdatedAt = DateTime.UtcNow;

        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("Updated hook {HookId} ({HookName})", hook.Id, hook.Name);

        return Ok(MapToResponse(hook));
    }

    /// <summary>Deletes a hook definition and all its execution logs.</summary>
    [HttpDelete("{id:guid}")]
    public async Task<IActionResult> Delete(Guid id, CancellationToken ct)
    {
        HookDefinition? hook = await _db.HookDefinitions.FirstOrDefaultAsync(h => h.Id == id, ct);
        if (hook is null)
            return NotFound(ProblemDetailsFor(404, "Hook not found."));

        _db.HookDefinitions.Remove(hook);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("Deleted hook {HookId} ({HookName})", hook.Id, hook.Name);

        return NoContent();
    }

    /// <summary>Sends a test payload to the hook URL to verify connectivity.</summary>
    [HttpPost("{id:guid}/test")]
    public async Task<IActionResult> Test(Guid id, CancellationToken ct)
    {
        HookDefinition? hook = await _db.HookDefinitions.FirstOrDefaultAsync(h => h.Id == id, ct);
        if (hook is null)
            return NotFound(ProblemDetailsFor(404, "Hook not found."));

        var testPayload = new HookPayload(
            EventType: "test",
            Timestamp: DateTime.UtcNow,
            CorrelationId: Guid.NewGuid().ToString(),
            Data: new Dictionary<string, object?>
            {
                ["message"] = "This is a test payload from Gatekeeper.",
                ["hookId"] = hook.Id.ToString(),
                ["hookName"] = hook.Name
            });

        HookExecutionResult result = await _hookExecutor.ExecuteAsync(hook, testPayload, ct);

        return Ok(new
        {
            result.Success,
            result.HttpStatusCode,
            result.ResponseBody,
            result.ErrorMessage,
            DurationMs = result.Duration.TotalMilliseconds
        });
    }

    /// <summary>Gets paginated execution logs for a specific hook.</summary>
    [HttpGet("{id:guid}/logs")]
    public async Task<IActionResult> GetLogs(
        Guid id,
        [FromQuery] int page = 1,
        [FromQuery] int pageSize = 25,
        CancellationToken ct = default)
    {
        bool hookExists = await _db.HookDefinitions.AnyAsync(h => h.Id == id, ct);
        if (!hookExists)
            return NotFound(ProblemDetailsFor(404, "Hook not found."));

        List<HookExecution> executions = await _db.HookExecutions
            .AsNoTracking()
            .Where(e => e.HookDefinitionId == id)
            .OrderByDescending(e => e.ExecutedAt)
            .Skip((page - 1) * pageSize)
            .Take(pageSize)
            .ToListAsync(ct);

        return Ok(executions.Select(MapExecutionToResponse));
    }

    // ── Helpers ────────────────────────────────────────────────────

    private static HookResponse MapToResponse(HookDefinition h) => new()
    {
        Id = h.Id,
        Name = h.Name,
        EventType = h.EventType.ToString(),
        Url = h.Url,
        HasSecret = !string.IsNullOrEmpty(h.SecretHash),
        TimeoutSeconds = h.TimeoutSeconds,
        MaxRetries = h.MaxRetries,
        IsActive = h.IsActive,
        TenantId = h.TenantId,
        CreatedAt = h.CreatedAt,
        UpdatedAt = h.UpdatedAt
    };

    private static HookExecutionLogResponse MapExecutionToResponse(HookExecution e) => new()
    {
        Id = e.Id,
        HookDefinitionId = e.HookDefinitionId,
        EventType = e.EventType.ToString(),
        HttpStatusCode = e.HttpStatusCode,
        Success = e.Success,
        AttemptNumber = e.AttemptNumber,
        ErrorMessage = e.ErrorMessage,
        ExecutedAt = e.ExecutedAt,
        DurationMs = e.Duration.TotalMilliseconds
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

    /// <summary>
    /// Computes SHA-256 hash of the HMAC secret for storage.
    /// </summary>
    private static string ComputeSecretHash(string secret)
    {
        byte[] hashBytes = SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(secret));
        return Convert.ToHexStringLower(hashBytes);
    }
}
