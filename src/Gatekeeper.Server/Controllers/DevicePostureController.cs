using Gatekeeper.Core.Interfaces;
using Microsoft.AspNetCore.Mvc;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Endpoint for submitting device posture data during authentication.
/// Evaluates the device against configured posture policies.
/// </summary>
[ApiController]
[Route("api/v1/auth/device-posture")]
public sealed class DevicePostureController : ControllerBase
{
    private readonly IDeviceTrustService _deviceTrustService;
    private readonly ILogger<DevicePostureController> _logger;

    /// <summary>
    /// Initializes a new instance of <see cref="DevicePostureController"/>.
    /// </summary>
    public DevicePostureController(
        IDeviceTrustService deviceTrustService,
        ILogger<DevicePostureController> logger)
    {
        _deviceTrustService = deviceTrustService;
        _logger = logger;
    }

    /// <summary>
    /// Submits device posture data for evaluation against the tenant's posture policies.
    /// </summary>
    [HttpPost]
    public async Task<IActionResult> SubmitPosture(
        [FromBody] DevicePostureRequest request,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(request.OsType))
            return Problem(title: "Missing os_type", statusCode: 400);

        var posture = new DevicePostureData(
            OsType: request.OsType,
            OsVersion: request.OsVersion ?? "",
            IsManaged: request.IsManaged,
            IsEncrypted: request.IsEncrypted,
            IsJailbroken: request.IsJailbroken,
            ComplianceState: request.ComplianceState,
            FirewallEnabled: request.FirewallEnabled,
            AntivirusEnabled: request.AntivirusEnabled);

        // Use a placeholder user ID if not authenticated.
        Guid userId = request.UserId ?? Guid.Empty;

        DevicePostureEvaluation evaluation = await _deviceTrustService.EvaluatePostureAsync(
            userId, posture, ct);

        int statusCode = evaluation.Trusted ? 200 : 403;

        return StatusCode(statusCode, new
        {
            trusted = evaluation.Trusted,
            violations = evaluation.Violations,
            evaluated_at = evaluation.EvaluatedAt
        });
    }
}

/// <summary>
/// Request body for submitting device posture data.
/// </summary>
public sealed class DevicePostureRequest
{
    /// <summary>Optional user ID for context.</summary>
    public Guid? UserId { get; set; }

    /// <summary>Operating system type (e.g., "Windows", "macOS", "iOS").</summary>
    public string OsType { get; set; } = string.Empty;

    /// <summary>Operating system version.</summary>
    public string? OsVersion { get; set; }

    /// <summary>Whether the device is MDM-managed.</summary>
    public bool IsManaged { get; set; }

    /// <summary>Whether full-disk encryption is enabled.</summary>
    public bool IsEncrypted { get; set; }

    /// <summary>Whether the device is jailbroken/rooted.</summary>
    public bool IsJailbroken { get; set; }

    /// <summary>MDM compliance state.</summary>
    public string? ComplianceState { get; set; }

    /// <summary>Whether firewall is enabled.</summary>
    public bool? FirewallEnabled { get; set; }

    /// <summary>Whether antivirus is active.</summary>
    public bool? AntivirusEnabled { get; set; }
}
