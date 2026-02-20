using System.Text.Json.Serialization;

namespace Gatekeeper.Core.Models.Dtos;

/// <summary>
/// A compliance evidence report generated for a specific framework and tenant.
/// </summary>
/// <param name="Framework">
/// The framework identifier (e.g., <c>"Soc2"</c>, <c>"Gdpr"</c>).
/// Corresponds to a <c>ComplianceFramework</c> enum value serialised as a string.
/// </param>
/// <param name="GeneratedAt">The UTC timestamp at which this report was generated.</param>
/// <param name="OverallStatus">
/// The aggregate compliance posture across all sections
/// (e.g., <c>"Compliant"</c>, <c>"NonCompliant"</c>, <c>"PartiallyCompliant"</c>).
/// </param>
/// <param name="Sections">Ordered list of compliance sections evaluated in the report.</param>
/// <param name="Summary">
/// A human-readable narrative summarising the compliance posture and any recommended actions.
/// </param>
public sealed record ComplianceReport(
    string Framework,
    DateTimeOffset GeneratedAt,
    string OverallStatus,
    List<ComplianceSection> Sections,
    string Summary
);

/// <summary>
/// A logical grouping of related controls within a compliance report
/// (e.g., "Access Control", "Audit Logging", "Encryption").
/// </summary>
/// <param name="Id">Machine-readable identifier for the section (e.g., <c>"CC6"</c> for SOC 2).</param>
/// <param name="Title">Human-readable section title.</param>
/// <param name="Status">
/// The aggregate status of all controls in this section
/// (e.g., <c>"Compliant"</c>, <c>"PartiallyCompliant"</c>).
/// </param>
/// <param name="Controls">Individual controls evaluated within this section.</param>
public sealed record ComplianceSection(
    string Id,
    string Title,
    string Status,
    List<ComplianceControl> Controls
);

/// <summary>
/// An individual compliance control with its current status and supporting evidence.
/// </summary>
/// <param name="ControlId">
/// The framework-specific control identifier (e.g., <c>"CC6.1"</c>, <c>"A.9.4.2"</c>).
/// </param>
/// <param name="Description">Description of what the control requires.</param>
/// <param name="Status">
/// The evaluated status of this control
/// (maps to <c>ComplianceControlStatus</c> enum values serialised as strings).
/// </param>
/// <param name="Evidence">
/// Optional human-readable evidence statement describing how the control is satisfied,
/// or why it is not applicable.
/// </param>
/// <param name="Recommendation">
/// Optional recommendation for remediating a non-compliant or partially-compliant control.
/// </param>
public sealed record ComplianceControl(
    string ControlId,
    string Description,
    string Status,
    string? Evidence,
    string? Recommendation
);
