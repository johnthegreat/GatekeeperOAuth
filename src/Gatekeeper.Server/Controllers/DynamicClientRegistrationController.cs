using System.Text.Json.Serialization;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Infrastructure.Services;
using Gatekeeper.Server.Attributes;
using Gatekeeper.Server.Configuration;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Dynamic Client Registration endpoints per RFC 7591 and RFC 7592.
/// POST   /connect/register           — Register a new client (RFC 7591 §3.1)
/// GET    /connect/register/{clientId} — Read client configuration (RFC 7592 §2.1)
/// PUT    /connect/register/{clientId} — Update client configuration (RFC 7592 §2.2)
/// DELETE /connect/register/{clientId} — Delete client (RFC 7592 §2.3)
/// </summary>
[FeatureGate(FeatureGateKeys.Dcr)]
[ApiController]
[Route("connect/register")]
public sealed class DynamicClientRegistrationController : ControllerBase
{
    private readonly IDynamicClientRegistrationService _dcrService;
    private readonly DcrOptions _dcrOptions;
    private readonly ILogger<DynamicClientRegistrationController> _logger;

    public DynamicClientRegistrationController(
        IDynamicClientRegistrationService dcrService,
        IOptions<DcrOptions> dcrOptions,
        ILogger<DynamicClientRegistrationController> logger)
    {
        _dcrService = dcrService;
        _dcrOptions = dcrOptions.Value;
        _logger = logger;
    }

    /// <summary>
    /// Register a new client (RFC 7591 §3.1).
    /// </summary>
    [HttpPost]
    [Consumes("application/json")]
    [Produces("application/json")]
    public async Task<IActionResult> Register(
        [FromBody] DcrRegistrationRequest request,
        CancellationToken ct)
    {
        if (!_dcrOptions.Enabled)
        {
            return StatusCode(403, new DcrErrorResponse("access_denied", "Dynamic client registration is disabled."));
        }

        // Extract initial access token from Authorization header
        string? initialAccessToken = ExtractBearerToken();

        try
        {
            DcrRegistrationResponse response = await _dcrService.RegisterAsync(request, initialAccessToken, ct);

            Response.Headers.CacheControl = "no-store";
            Response.Headers.Pragma = "no-cache";

            return StatusCode(201, response);
        }
        catch (DcrException ex)
        {
            int statusCode = ex.ErrorCode switch
            {
                "invalid_redirect_uri" => 400,
                "invalid_client_metadata" => 400,
                "invalid_software_statement" => 400,
                "invalid_token" => 401,
                _ => 400
            };

            return StatusCode(statusCode, new DcrErrorResponse(ex.ErrorCode, ex.ErrorDescription));
        }
    }

    /// <summary>
    /// Read client configuration (RFC 7592 §2.1).
    /// </summary>
    [HttpGet("{clientId}")]
    [Produces("application/json")]
    public async Task<IActionResult> Read(string clientId, CancellationToken ct)
    {
        string? registrationAccessToken = ExtractBearerToken();
        if (string.IsNullOrWhiteSpace(registrationAccessToken))
        {
            return Unauthorized(new DcrErrorResponse("invalid_token", "Bearer token required."));
        }

        try
        {
            DcrRegistrationResponse response = await _dcrService.ReadAsync(clientId, registrationAccessToken, ct);

            Response.Headers.CacheControl = "no-store";

            return Ok(response);
        }
        catch (DcrException ex)
        {
            return StatusCode(ex.ErrorCode == "invalid_client" ? 404 : 401,
                new DcrErrorResponse(ex.ErrorCode, ex.ErrorDescription));
        }
    }

    /// <summary>
    /// Update client configuration (RFC 7592 §2.2).
    /// </summary>
    [HttpPut("{clientId}")]
    [Consumes("application/json")]
    [Produces("application/json")]
    public async Task<IActionResult> Update(
        string clientId,
        [FromBody] DcrRegistrationRequest request,
        CancellationToken ct)
    {
        string? registrationAccessToken = ExtractBearerToken();
        if (string.IsNullOrWhiteSpace(registrationAccessToken))
        {
            return Unauthorized(new DcrErrorResponse("invalid_token", "Bearer token required."));
        }

        try
        {
            DcrRegistrationResponse response = await _dcrService.UpdateAsync(
                clientId, registrationAccessToken, request, ct);

            Response.Headers.CacheControl = "no-store";

            return Ok(response);
        }
        catch (DcrException ex)
        {
            int statusCode = ex.ErrorCode switch
            {
                "invalid_client" => 404,
                "invalid_token" => 401,
                _ => 400
            };

            return StatusCode(statusCode, new DcrErrorResponse(ex.ErrorCode, ex.ErrorDescription));
        }
    }

    /// <summary>
    /// Delete client (RFC 7592 §2.3).
    /// </summary>
    [HttpDelete("{clientId}")]
    public async Task<IActionResult> Delete(string clientId, CancellationToken ct)
    {
        string? registrationAccessToken = ExtractBearerToken();
        if (string.IsNullOrWhiteSpace(registrationAccessToken))
        {
            return Unauthorized(new DcrErrorResponse("invalid_token", "Bearer token required."));
        }

        try
        {
            await _dcrService.DeleteAsync(clientId, registrationAccessToken, ct);
            return NoContent();
        }
        catch (DcrException ex)
        {
            return StatusCode(ex.ErrorCode == "invalid_client" ? 404 : 401,
                new DcrErrorResponse(ex.ErrorCode, ex.ErrorDescription));
        }
    }

    private string? ExtractBearerToken()
    {
        string? authHeader = Request.Headers.Authorization.FirstOrDefault();
        if (authHeader is null || !authHeader.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
            return null;

        return authHeader["Bearer ".Length..].Trim();
    }
}

internal sealed record DcrErrorResponse(
    string Error,
    string? ErrorDescription = null);
