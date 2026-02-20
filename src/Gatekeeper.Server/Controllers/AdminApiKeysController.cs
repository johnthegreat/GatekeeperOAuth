using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Microsoft.AspNetCore.Mvc;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Admin API for API key management.
/// Errors use RFC 7807 Problem Details format.
/// </summary>
[ApiController]
[Route("api/v1/api-keys")]
public sealed class AdminApiKeysController : ControllerBase
{
    private readonly IApiKeyService _apiKeyService;
    private readonly ITenantProvider _tenantProvider;

    public AdminApiKeysController(
        IApiKeyService apiKeyService,
        ITenantProvider tenantProvider)
    {
        _apiKeyService = apiKeyService;
        _tenantProvider = tenantProvider;
    }

    /// <summary>Lists API keys with pagination.</summary>
    [HttpGet]
    public async Task<IActionResult> List(
        [FromQuery] int page = 1,
        [FromQuery] int pageSize = 25,
        CancellationToken ct = default)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        IReadOnlyList<ApiKey> keys = await _apiKeyService.ListAsync(tenantId, page, pageSize, ct);
        return Ok(keys.Select(MapToResponse));
    }

    /// <summary>Gets an API key by ID.</summary>
    [HttpGet("{id:guid}")]
    public async Task<IActionResult> GetById(Guid id, CancellationToken ct)
    {
        ApiKey? key = await _apiKeyService.FindByIdAsync(id, ct);
        if (key is null)
            return NotFound(ProblemDetailsFor(404, "API key not found."));
        return Ok(MapToResponse(key));
    }

    /// <summary>Creates a new API key. Returns the plaintext key once.</summary>
    [HttpPost]
    public async Task<IActionResult> Create(
        [FromBody] CreateApiKeyRequest request, CancellationToken ct)
    {
        var apiKey = new ApiKey
        {
            Name = request.Name,
            Scopes = request.Scopes ?? string.Empty,
            ExpiresAt = request.ExpiresAt
        };

        (ApiKey created, string plaintextKey) = await _apiKeyService.CreateAsync(apiKey, ct);

        return CreatedAtAction(
            nameof(GetById),
            new { id = created.Id },
            new
            {
                api_key = MapToResponse(created),
                key = plaintextKey,
                message = "Store the key securely - it will not be shown again."
            });
    }

    /// <summary>Revokes an API key.</summary>
    [HttpDelete("{id:guid}")]
    public async Task<IActionResult> Revoke(Guid id, CancellationToken ct)
    {
        try
        {
            await _apiKeyService.RevokeAsync(id, ct);
            return NoContent();
        }
        catch (InvalidOperationException ex) when (ex.Message.Contains("not found"))
        {
            return NotFound(ProblemDetailsFor(404, ex.Message));
        }
    }

    private static object MapToResponse(ApiKey k) => new
    {
        k.Id,
        k.TenantId,
        k.Name,
        k.KeyPrefix,
        k.Scopes,
        k.IsActive,
        k.ExpiresAt,
        k.LastUsedAt,
        k.CreatedAt
    };

    private static object ProblemDetailsFor(int status, string detail) => new
    {
        type = $"https://httpstatuses.com/{status}",
        title = status == 404 ? "Not Found" : "Error",
        status,
        detail
    };
}

/// <summary>Request DTO for creating an API key.</summary>
public sealed record CreateApiKeyRequest
{
    public string Name { get; init; } = string.Empty;
    public string? Scopes { get; init; }
    public DateTimeOffset? ExpiresAt { get; init; }
}
