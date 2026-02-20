using System.Text.Json;
using Gatekeeper.Core.Interfaces;
using Microsoft.AspNetCore.Mvc;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// JSON Web Key Set (JWKS) endpoint (RFC 7517).
/// GET /.well-known/jwks
/// Returns all active public keys for token signature verification.
/// </summary>
[ApiController]
public sealed class JwksController : ControllerBase
{
    private readonly IKeyManager _keyManager;

    public JwksController(IKeyManager keyManager)
    {
        _keyManager = keyManager;
    }

    /// <summary>
    /// Returns the JWKS document containing all active public signing keys.
    /// </summary>
    [HttpGet("/.well-known/jwks")]
    [Produces("application/json")]
    public async Task<IActionResult> GetJwks(CancellationToken ct)
    {
        string jwksJson = await _keyManager.GetJwksJsonAsync(ct);

        // Parse and return as proper JSON (not double-serialized string).
        JsonDocument doc = JsonDocument.Parse(jwksJson);

        // Allow caching: keys change infrequently.
        Response.Headers.CacheControl = "public, max-age=3600";

        return Ok(doc.RootElement);
    }
}
