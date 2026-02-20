using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.AspNetCore.Mvc;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Admin API for OAuth client management.
/// All endpoints require X-Api-Key authentication (AdminApiKeyMiddleware).
/// Errors use RFC 7807 Problem Details format.
/// </summary>
[ApiController]
[Route("api/v1/clients")]
public sealed class AdminClientsController : ControllerBase
{
    private readonly IClientService _clientService;
    private readonly IPasswordHasher _passwordHasher;
    private readonly ITenantProvider _tenantProvider;
    private readonly IEventPublisher _eventPublisher;
    private readonly GatekeeperDbContext _db;

    public AdminClientsController(
        IClientService clientService,
        IPasswordHasher passwordHasher,
        ITenantProvider tenantProvider,
        IEventPublisher eventPublisher,
        GatekeeperDbContext db)
    {
        _clientService = clientService;
        _passwordHasher = passwordHasher;
        _tenantProvider = tenantProvider;
        _eventPublisher = eventPublisher;
        _db = db;
    }

    /// <summary>Lists clients with pagination.</summary>
    [HttpGet]
    public async Task<IActionResult> List(
        [FromQuery] int page = 1,
        [FromQuery] int pageSize = 25,
        CancellationToken ct = default)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        IReadOnlyList<Client> clients = await _clientService.ListAsync(tenantId, page, pageSize, ct);
        return Ok(clients.Select(MapToResponse));
    }

    /// <summary>Gets a client by ID.</summary>
    [HttpGet("{id:guid}")]
    public async Task<IActionResult> GetById(Guid id, CancellationToken ct)
    {
        Client? client = await _clientService.FindByIdAsync(id, ct);
        if (client is null)
            return NotFound(ProblemDetailsFor(404, "Client not found."));

        return Ok(MapToResponse(client));
    }

    /// <summary>Creates a new client. Returns the client and a plaintext secret if confidential.</summary>
    [HttpPost]
    public async Task<IActionResult> Create(
        [FromBody] CreateClientRequest request, CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        var client = new Client
        {
            TenantId = tenantId,
            ClientId = request.ClientId ?? Guid.NewGuid().ToString("N"),
            ClientName = request.ClientName,
            ClientType = request.ClientType,
            IsActive = true,
            RequireClientSecret = request.RequireClientSecret,
            RequirePkce = request.RequirePkce,
            AllowedGrantTypes = string.Join(",", request.AllowedGrantTypes ?? []),
            AccessTokenLifetimeSeconds = request.AccessTokenLifetimeSeconds ?? 300,
            RefreshTokenLifetimeSeconds = request.RefreshTokenLifetimeSeconds,
            AllowOfflineAccess = request.AllowOfflineAccess,
            Description = request.Description,
            ClientUri = request.ClientUri,
            LogoUri = request.LogoUri
        };

        // Generate a secret for confidential/service clients.
        string? plaintextSecret = null;
        if (request.RequireClientSecret)
        {
            plaintextSecret = GenerateClientSecret();
            client.Secrets.Add(new ClientSecret
            {
                Id = Guid.NewGuid(),
                HashedValue = _passwordHasher.HashPassword(plaintextSecret),
                Description = "Initial secret",
                IsActive = true,
                CreatedAt = DateTimeOffset.UtcNow
            });
        }

        Client created = await _clientService.CreateAsync(client, ct);

        var response = MapToResponse(created);
        return CreatedAtAction(
            nameof(GetById),
            new { id = created.Id },
            new { client = response, secret = plaintextSecret });
    }

    /// <summary>Updates an existing client.</summary>
    [HttpPut("{id:guid}")]
    public async Task<IActionResult> Update(
        Guid id, [FromBody] UpdateClientRequest request, CancellationToken ct)
    {
        Client? existing = await _clientService.FindByIdAsync(id, ct);
        if (existing is null)
            return NotFound(ProblemDetailsFor(404, "Client not found."));

        if (request.ClientName is not null) existing.ClientName = request.ClientName;
        if (request.IsActive.HasValue) existing.IsActive = request.IsActive.Value;
        if (request.AllowedGrantTypes is not null)
            existing.AllowedGrantTypes = string.Join(",", request.AllowedGrantTypes);
        if (request.AccessTokenLifetimeSeconds.HasValue)
            existing.AccessTokenLifetimeSeconds = request.AccessTokenLifetimeSeconds.Value;
        if (request.RefreshTokenLifetimeSeconds.HasValue)
            existing.RefreshTokenLifetimeSeconds = request.RefreshTokenLifetimeSeconds;
        if (request.AllowOfflineAccess.HasValue)
            existing.AllowOfflineAccess = request.AllowOfflineAccess.Value;
        if (request.Description is not null) existing.Description = request.Description;

        Client updated = await _clientService.UpdateAsync(existing, ct);
        return Ok(MapToResponse(updated));
    }

    /// <summary>Deletes a client.</summary>
    [HttpDelete("{id:guid}")]
    public async Task<IActionResult> Delete(Guid id, CancellationToken ct)
    {
        Client? existing = await _clientService.FindByIdAsync(id, ct);
        if (existing is null)
            return NotFound(ProblemDetailsFor(404, "Client not found."));

        await _clientService.DeleteAsync(id, ct);
        return NoContent();
    }

    /// <summary>Rotates a client secret. Returns the new plaintext secret once.</summary>
    [HttpPost("{id:guid}/secrets/rotate")]
    public async Task<IActionResult> RotateSecret(Guid id, CancellationToken ct)
    {
        Client? client = await _clientService.FindByIdAsync(id, ct);
        if (client is null)
            return NotFound(ProblemDetailsFor(404, "Client not found."));

        if (!client.RequireClientSecret)
        {
            return BadRequest(ProblemDetailsFor(400, "Client does not use secrets."));
        }

        string plaintextSecret = GenerateClientSecret();
        var newSecret = new ClientSecret
        {
            Id = Guid.NewGuid(),
            ClientId = client.Id,
            HashedValue = _passwordHasher.HashPassword(plaintextSecret),
            Description = $"Rotated {DateTimeOffset.UtcNow:yyyy-MM-dd}",
            IsActive = true,
            CreatedAt = DateTimeOffset.UtcNow
        };

        _db.ClientSecrets.Add(newSecret);
        await _db.SaveChangesAsync(ct);

        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        await _eventPublisher.PublishAsync(new DomainEvent(
            Guid.NewGuid(),
            EventType.ClientSecretRotated,
            tenantId,
            ActorType.System,
            null,
            "Client",
            client.Id.ToString(),
            DateTimeOffset.UtcNow,
            null,
            new Dictionary<string, object>
            {
                ["client_id"] = client.ClientId
            }), ct);

        return Ok(new
        {
            secret = plaintextSecret,
            secret_id = newSecret.Id,
            message = "Secret rotated successfully. Store the secret securely — it will not be shown again."
        });
    }

    // ── Helpers ────────────────────────────────────────────────────

    private static string GenerateClientSecret()
    {
        Span<byte> bytes = stackalloc byte[32];
        System.Security.Cryptography.RandomNumberGenerator.Fill(bytes);
        return Convert.ToBase64String(bytes);
    }

    private static object MapToResponse(Client c) => new
    {
        c.Id,
        c.ClientId,
        c.ClientName,
        ClientType = c.ClientType.ToString(),
        c.IsActive,
        c.RequireClientSecret,
        c.RequirePkce,
        AllowedGrantTypes = c.AllowedGrantTypes.Split(',', StringSplitOptions.RemoveEmptyEntries),
        c.AccessTokenLifetimeSeconds,
        c.RefreshTokenLifetimeSeconds,
        c.AllowOfflineAccess,
        c.Description,
        c.ClientUri,
        c.LogoUri,
        Scopes = c.Scopes?.Select(cs => cs.Scope?.Name).Where(n => n is not null) ?? [],
        c.CreatedAt,
        c.UpdatedAt
    };

    private static object ProblemDetailsFor(int status, string detail) => new
    {
        type = $"https://httpstatuses.com/{status}",
        title = status == 404 ? "Not Found" : "Error",
        status,
        detail
    };
}

/// <summary>Request DTO for creating a client.</summary>
public sealed record CreateClientRequest
{
    public string? ClientId { get; init; }
    public string ClientName { get; init; } = string.Empty;
    public Core.Constants.ClientType ClientType { get; init; }
    public bool RequireClientSecret { get; init; }
    public bool RequirePkce { get; init; }
    public IReadOnlyList<string>? AllowedGrantTypes { get; init; }
    public int? AccessTokenLifetimeSeconds { get; init; }
    public int? RefreshTokenLifetimeSeconds { get; init; }
    public bool AllowOfflineAccess { get; init; }
    public string? Description { get; init; }
    public string? ClientUri { get; init; }
    public string? LogoUri { get; init; }
}

/// <summary>Request DTO for updating a client.</summary>
public sealed record UpdateClientRequest
{
    public string? ClientName { get; init; }
    public bool? IsActive { get; init; }
    public IReadOnlyList<string>? AllowedGrantTypes { get; init; }
    public int? AccessTokenLifetimeSeconds { get; init; }
    public int? RefreshTokenLifetimeSeconds { get; init; }
    public bool? AllowOfflineAccess { get; init; }
    public string? Description { get; init; }
}
