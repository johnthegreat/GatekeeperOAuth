using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models.Dtos;
using Microsoft.AspNetCore.Mvc;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// OIDC Userinfo endpoint (OIDC Core §5.3).
/// GET /connect/userinfo
/// </summary>
[ApiController]
[Route("connect")]
public sealed class UserinfoController : ControllerBase
{
    private readonly ITokenService _tokenService;
    private readonly IScopeClaimMapper _scopeClaimMapper;
    private readonly ILogger<UserinfoController> _logger;

    public UserinfoController(
        ITokenService tokenService,
        IScopeClaimMapper scopeClaimMapper,
        ILogger<UserinfoController> logger)
    {
        _tokenService = tokenService;
        _scopeClaimMapper = scopeClaimMapper;
        _logger = logger;
    }

    /// <summary>
    /// Returns claims about the authenticated user.
    /// </summary>
    [HttpGet("userinfo")]
    [Produces("application/json")]
    public async Task<IActionResult> GetUserinfo(CancellationToken ct)
    {
        // Extract Bearer token
        string? authorization = Request.Headers.Authorization.FirstOrDefault();
        if (string.IsNullOrWhiteSpace(authorization) || !authorization.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
        {
            Response.Headers["WWW-Authenticate"] = "Bearer";
            return Unauthorized();
        }

        string token = authorization["Bearer ".Length..].Trim();

        // Validate access token
        TokenValidationResult validation = await _tokenService.ValidateAccessTokenAsync(token, ct);
        if (!validation.IsValid)
        {
            Response.Headers["WWW-Authenticate"] = "Bearer error=\"invalid_token\"";
            return Unauthorized();
        }

        // Verify openid scope present
        if (validation.Scopes is null || !validation.Scopes.Contains("openid"))
        {
            Response.Headers["WWW-Authenticate"] = "Bearer error=\"insufficient_scope\"";
            return StatusCode(StatusCodes.Status403Forbidden);
        }

        if (string.IsNullOrEmpty(validation.Subject) || !Guid.TryParse(validation.Subject, out Guid userId))
        {
            return Unauthorized();
        }

        // Get claim values based on granted scopes
        IDictionary<string, object> claims =
            await _scopeClaimMapper.GetClaimValuesAsync(userId, validation.Scopes, ct);

        // Ensure sub is always present
        claims["sub"] = validation.Subject;

        return Ok(claims);
    }
}
