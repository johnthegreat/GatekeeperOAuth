using System.Security.Cryptography;
using System.Text;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Server.Attributes;
using Microsoft.AspNetCore.Mvc;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Device Authorization Flow verification endpoints (RFC 8628 §3.3).
/// Users enter their user_code here to authorize devices.
/// </summary>
[ApiController]
[Route("device")]
public sealed class DeviceController : ControllerBase
{
    private readonly IDeviceCodeStore _deviceCodeStore;
    private readonly ISessionStore _sessionStore;
    private readonly ILogger<DeviceController> _logger;

    public DeviceController(
        IDeviceCodeStore deviceCodeStore,
        ISessionStore sessionStore,
        ILogger<DeviceController> logger)
    {
        _deviceCodeStore = deviceCodeStore;
        _sessionStore = sessionStore;
        _logger = logger;
    }

    /// <summary>
    /// Device verification page.
    /// GET /device?user_code={code}
    /// </summary>
    [HttpGet]
    [Produces("application/json")]
    public async Task<IActionResult> VerificationPage(
        [FromQuery(Name = "user_code")] string? userCode,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(userCode))
        {
            // Return instructions for user to enter code
            return Ok(new
            {
                message = "Enter the code displayed on your device",
                instructions = "POST to /device/verify with user_code and session_token"
            });
        }

        // Lookup device code by user code
        DeviceCode? deviceCode = await _deviceCodeStore.GetByUserCodeAsync(userCode, ct);

        if (deviceCode is null)
        {
            return NotFound(new { error = "invalid_user_code", error_description = "User code not found or expired." });
        }

        if (deviceCode.ExpiresAt <= DateTimeOffset.UtcNow)
        {
            return BadRequest(new { error = "expired_token", error_description = "User code has expired." });
        }

        // Return device code details for user review
        return Ok(new
        {
            user_code = deviceCode.UserCode,
            client_name = deviceCode.Client.ClientName ?? deviceCode.Client.ClientId,
            scopes = deviceCode.Scopes.Split(' ', StringSplitOptions.RemoveEmptyEntries),
            expires_at = deviceCode.ExpiresAt,
            status = deviceCode.Status.ToString().ToLowerInvariant(),
            message = "POST to /device/authorize to approve or /device/deny to reject"
        });
    }

    /// <summary>
    /// Authorize a device (user approves the authorization request).
    /// POST /device/authorize
    /// Requires authenticated session.
    /// </summary>
    [HttpPost("authorize")]
    [Consumes("application/json")]
    [Produces("application/json")]
    public async Task<IActionResult> Authorize(
        [FromHeader(Name = "X-Session-Token")] string? sessionToken,
        [FromBody] DeviceAuthorizationRequest request,
        CancellationToken ct)
    {
        // Validate session token
        if (string.IsNullOrWhiteSpace(sessionToken))
        {
            return Unauthorized(new { error = "unauthorized", error_description = "Session token required." });
        }

        string sessionHash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(sessionToken)));
        Session? session = await _sessionStore.GetAsync(sessionHash, ct);

        if (session is null || session.ExpiresAt <= DateTimeOffset.UtcNow)
        {
            return Unauthorized(new { error = "invalid_session", error_description = "Session expired or invalid." });
        }

        // Lookup device code
        DeviceCode? deviceCode = await _deviceCodeStore.GetByUserCodeAsync(request.UserCode, ct);

        if (deviceCode is null)
        {
            return NotFound(new { error = "invalid_user_code", error_description = "User code not found." });
        }

        if (deviceCode.ExpiresAt <= DateTimeOffset.UtcNow)
        {
            return BadRequest(new { error = "expired_token", error_description = "User code has expired." });
        }

        // Authorize the device
        await _deviceCodeStore.AuthorizeAsync(deviceCode.Id, session.UserId, ct);

        _logger.LogInformation("Device {UserCode} authorized by user {UserId}", request.UserCode, session.UserId);

        return Ok(new
        {
            message = "Device authorized successfully",
            user_code = request.UserCode,
            instructions = "You can now return to your device"
        });
    }

    /// <summary>
    /// Deny a device authorization request (user rejects).
    /// POST /device/deny
    /// Requires authenticated session.
    /// </summary>
    [HttpPost("deny")]
    [Consumes("application/json")]
    [Produces("application/json")]
    public async Task<IActionResult> Deny(
        [FromHeader(Name = "X-Session-Token")] string? sessionToken,
        [FromBody] DeviceAuthorizationRequest request,
        CancellationToken ct)
    {
        // Validate session token
        if (string.IsNullOrWhiteSpace(sessionToken))
        {
            return Unauthorized(new { error = "unauthorized", error_description = "Session token required." });
        }

        string sessionHash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(sessionToken)));
        Session? session = await _sessionStore.GetAsync(sessionHash, ct);

        if (session is null || session.ExpiresAt <= DateTimeOffset.UtcNow)
        {
            return Unauthorized(new { error = "invalid_session", error_description = "Session expired or invalid." });
        }

        // Lookup device code
        DeviceCode? deviceCode = await _deviceCodeStore.GetByUserCodeAsync(request.UserCode, ct);

        if (deviceCode is null)
        {
            return NotFound(new { error = "invalid_user_code", error_description = "User code not found." });
        }

        // Deny the device
        await _deviceCodeStore.DenyAsync(deviceCode.Id, ct);

        _logger.LogInformation("Device {UserCode} denied by user {UserId}", request.UserCode, session.UserId);

        return Ok(new
        {
            message = "Device authorization denied",
            user_code = request.UserCode
        });
    }
}

/// <summary>
/// Request to authorize or deny a device.
/// </summary>
public sealed record DeviceAuthorizationRequest(string UserCode);
