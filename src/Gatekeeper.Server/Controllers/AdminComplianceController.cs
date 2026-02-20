using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Server.Attributes;
using Microsoft.AspNetCore.Mvc;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Admin API for generating on-demand compliance evidence reports.
/// Errors use RFC 7807 Problem Details format.
/// </summary>
[FeatureGate(FeatureGateKeys.Compliance)]
[ApiController]
[Route("api/v1/admin/compliance")]
public sealed class AdminComplianceController : ControllerBase
{
    private readonly IEnumerable<IComplianceReportService> _reporters;
    private readonly ITenantProvider _tenantProvider;
    private readonly ILogger<AdminComplianceController> _logger;

    /// <summary>
    /// Initializes a new instance of <see cref="AdminComplianceController"/>.
    /// </summary>
    public AdminComplianceController(
        IEnumerable<IComplianceReportService> reporters,
        ITenantProvider tenantProvider,
        ILogger<AdminComplianceController> logger)
    {
        _reporters = reporters;
        _tenantProvider = tenantProvider;
        _logger = logger;
    }

    /// <summary>
    /// Lists all compliance frameworks for which reports can be generated.
    /// </summary>
    [HttpGet("frameworks")]
    public async Task<IActionResult> ListFrameworks(CancellationToken ct)
    {
        var frameworks = new HashSet<ComplianceFramework>();

        foreach (IComplianceReportService reporter in _reporters)
        {
            IReadOnlyList<ComplianceFramework> supported = await reporter.GetSupportedFrameworksAsync(ct);
            foreach (ComplianceFramework fw in supported)
                frameworks.Add(fw);
        }

        return Ok(new { frameworks = frameworks.Select(f => f.ToString()).OrderBy(f => f) });
    }

    /// <summary>
    /// Generates a compliance report for the specified framework.
    /// </summary>
    /// <param name="framework">The framework name (e.g., "Soc2", "Iso27001").</param>
    /// <param name="ct">Cancellation token.</param>
    [HttpGet("{framework}")]
    public async Task<IActionResult> GenerateReport(string framework, CancellationToken ct)
    {
        if (!Enum.TryParse<ComplianceFramework>(framework, ignoreCase: true, out ComplianceFramework parsed))
        {
            return Problem(
                title: "Unknown compliance framework",
                detail: $"Framework '{framework}' is not recognised. Use GET /api/v1/admin/compliance/frameworks to list available frameworks.",
                statusCode: 400);
        }

        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        // Find a reporter that supports this framework.
        foreach (IComplianceReportService reporter in _reporters)
        {
            IReadOnlyList<ComplianceFramework> supported = await reporter.GetSupportedFrameworksAsync(ct);
            if (supported.Contains(parsed))
            {
                _logger.LogInformation(
                    "Generating {Framework} compliance report for tenant {TenantId}",
                    parsed, tenantId);

                ComplianceReport report = await reporter.GenerateReportAsync(parsed, tenantId, ct);
                return Ok(report);
            }
        }

        return Problem(
            title: "Framework not supported",
            detail: $"No compliance reporter is registered for framework '{framework}'.",
            statusCode: 404);
    }
}
