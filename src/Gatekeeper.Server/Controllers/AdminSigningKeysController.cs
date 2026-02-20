using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Microsoft.AspNetCore.Mvc;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Admin API for signing key management.
/// </summary>
[ApiController]
[Route("api/v1/signing-keys")]
public sealed class AdminSigningKeysController : ControllerBase
{
    private readonly ISigningKeyService _signingKeyService;

    public AdminSigningKeysController(ISigningKeyService signingKeyService)
    {
        _signingKeyService = signingKeyService;
    }

    /// <summary>Lists all signing keys (public metadata only, no private key material).</summary>
    [HttpGet]
    public async Task<IActionResult> List(CancellationToken ct)
    {
        IReadOnlyList<SigningKey> keys = await _signingKeyService.ListAsync(ct);
        return Ok(keys.Select(MapToResponse));
    }

    /// <summary>Rotates the active key for the specified algorithm.</summary>
    [HttpPost("rotate")]
    public async Task<IActionResult> Rotate(
        [FromBody] RotateKeyRequest request, CancellationToken ct)
    {
        SigningKey newKey = await _signingKeyService.RotateAsync(request.Algorithm, ct);
        return Ok(MapToResponse(newKey));
    }

    /// <summary>Revokes a signing key.</summary>
    [HttpDelete("{id:guid}")]
    public async Task<IActionResult> Revoke(Guid id, CancellationToken ct)
    {
        await _signingKeyService.RevokeAsync(id, ct);
        return NoContent();
    }

    private static object MapToResponse(SigningKey k) => new
    {
        k.Id,
        k.KeyId,
        Algorithm = k.Algorithm.ToString(),
        Status = k.Status.ToString(),
        k.ActivatedAt,
        k.RotatedAt,
        k.RevokedAt,
        k.ExpiresAt,
        k.CreatedAt
    };
}

/// <summary>Request DTO for key rotation.</summary>
public sealed record RotateKeyRequest
{
    public SigningAlgorithm Algorithm { get; init; }
}
