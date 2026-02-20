using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Models.Dtos;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Generates compliance evidence reports for registered frameworks by inspecting
/// the tenant's configuration, audit log, and policy settings.
/// </summary>
public interface IComplianceReportService
{
    /// <summary>
    /// Generates a compliance report for the specified framework and tenant.
    /// The report is produced on-demand by examining current configuration and
    /// recent audit evidence — it is not persisted.
    /// </summary>
    /// <param name="framework">The compliance framework to evaluate against.</param>
    /// <param name="tenantId">The tenant for which the report is generated.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>
    /// A <see cref="ComplianceReport"/> containing all evaluated sections, individual
    /// control statuses, supporting evidence, and an overall posture summary.
    /// </returns>
    Task<ComplianceReport> GenerateReportAsync(
        ComplianceFramework framework,
        Guid tenantId,
        CancellationToken ct);

    /// <summary>
    /// Returns the list of compliance frameworks this service can generate reports for.
    /// Implementations may conditionally exclude frameworks that require optional
    /// infrastructure (e.g., OPA) when that infrastructure is not configured.
    /// </summary>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>A read-only list of supported <see cref="ComplianceFramework"/> values.</returns>
    Task<IReadOnlyList<ComplianceFramework>> GetSupportedFrameworksAsync(CancellationToken ct);
}
