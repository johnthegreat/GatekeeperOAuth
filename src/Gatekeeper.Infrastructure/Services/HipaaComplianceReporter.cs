using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// Generates HIPAA Security Rule compliance reports by evaluating
/// Administrative Safeguards (§164.308), Physical Safeguards (§164.310),
/// and Technical Safeguards (§164.312).
/// </summary>
public sealed class HipaaComplianceReporter : IComplianceReportService
{
    private const string SecuritySection = "GATEKEEPER:Security";
    private const string RateLimitingSection = "GATEKEEPER:RateLimiting";

    private readonly GatekeeperDbContext _db;
    private readonly IEventPublisher _eventPublisher;
    private readonly ITenantProvider _tenantProvider;
    private readonly IConfiguration _configuration;
    private readonly ILogger<HipaaComplianceReporter> _logger;

    /// <summary>
    /// Initializes a new instance of <see cref="HipaaComplianceReporter"/>.
    /// </summary>
    public HipaaComplianceReporter(
        GatekeeperDbContext db,
        IEventPublisher eventPublisher,
        ITenantProvider tenantProvider,
        IConfiguration configuration,
        ILogger<HipaaComplianceReporter> logger)
    {
        _db = db;
        _eventPublisher = eventPublisher;
        _tenantProvider = tenantProvider;
        _configuration = configuration;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<ComplianceReport> GenerateReportAsync(
        ComplianceFramework framework,
        Guid tenantId,
        CancellationToken ct)
    {
        if (framework != ComplianceFramework.Hipaa)
        {
            throw new ArgumentException(
                $"This reporter only supports {ComplianceFramework.Hipaa}. Got: {framework}",
                nameof(framework));
        }

        _logger.LogInformation(
            "Generating HIPAA Security Rule compliance report for tenant {TenantId}",
            tenantId);

        // ── Read security configuration ───────────────────────────────────
        string keyEncryptionKey = _configuration[$"{SecuritySection}:KeyEncryptionKey"] ?? string.Empty;
        int passwordMinLength = _configuration.GetValue($"{SecuritySection}:PasswordMinLength", 12);
        int keyRotationDays = _configuration.GetValue($"{SecuritySection}:KeyRotationDays", 90);
        int sessionLifetimeHours = _configuration.GetValue($"{SecuritySection}:SessionLifetimeHours", 24);
        int requestsPerMinute = _configuration.GetValue($"{RateLimitingSection}:RequestsPerMinute", 60);

        // ── Gather database evidence ──────────────────────────────────────
        int policyCount = await _db.PolicyRules
            .AsNoTracking()
            .CountAsync(ct);

        int activeSigningKeyCount = await _db.SigningKeys
            .AsNoTracking()
            .CountAsync(k => k.Status == SigningKeyStatus.Active, ct);

        int baaCount = await _db.BusinessAssociateAgreements
            .AsNoTracking()
            .CountAsync(ct);

        int phiPolicyCount = await _db.PhiAccessPolicies
            .AsNoTracking()
            .CountAsync(p => p.IsActive, ct);

        bool hasKeyEncryptionKey = !string.IsNullOrWhiteSpace(keyEncryptionKey);
        bool passwordPolicyMet = passwordMinLength >= 12;
        bool keyRotationConfigured = keyRotationDays > 0;
        bool sessionTimeoutConfigured = sessionLifetimeHours > 0;
        bool rateLimitingConfigured = requestsPerMinute > 0;

        // ══════════════════════════════════════════════════════════════════
        // §164.308 — Administrative Safeguards
        // ══════════════════════════════════════════════════════════════════

        ComplianceControl admin_access = BuildControl(
            controlId: "§164.308(a)(3)",
            description: "Workforce Security — Procedures to ensure workforce members have appropriate access to ePHI and prevent unauthorized access.",
            compliant: policyCount > 0,
            evidence: policyCount > 0
                ? $"{policyCount} RBAC/ABAC policy rule(s) enforce workforce access control."
                : null,
            recommendation: policyCount == 0
                ? "Define RBAC/ABAC policies to restrict workforce access to ePHI based on role and need."
                : null);

        ComplianceControl admin_audit = BuildControl(
            controlId: "§164.308(a)(1)(ii)(D)",
            description: "Information System Activity Review — Regular review of audit logs, access reports, and security incident tracking.",
            compliant: true,
            evidence: "IEventPublisher publishes all significant actions. Audit log hash-chaining provides tamper-evident trail. AuditLoggingMiddleware captures all requests.",
            recommendation: null);

        ComplianceControl admin_contingency = BuildControl(
            controlId: "§164.308(a)(7)",
            description: "Contingency Plan — Establish policies for responding to emergencies that damage systems containing ePHI.",
            compliant: false,
            evidence: null,
            recommendation: "Establish and document data backup plan, disaster recovery plan, and emergency mode operations plan. Periodically test contingency procedures.");

        ComplianceControl admin_baa = BuildControl(
            controlId: "§164.308(b)(1)",
            description: "Business Associate Contracts — Written contracts with business associates that handle ePHI.",
            compliant: baaCount > 0,
            evidence: baaCount > 0
                ? $"{baaCount} Business Associate Agreement(s) are on file."
                : null,
            recommendation: baaCount == 0
                ? "Execute Business Associate Agreements with all third parties that create, receive, maintain, or transmit ePHI."
                : null);

        ComplianceControl admin_risk = BuildControl(
            controlId: "§164.308(a)(1)(ii)(A)",
            description: "Risk Analysis — Conduct accurate and thorough assessment of potential risks to ePHI.",
            compliant: phiPolicyCount > 0,
            evidence: phiPolicyCount > 0
                ? $"{phiPolicyCount} active PHI access policy(ies) enforce minimum necessary rule."
                : null,
            recommendation: phiPolicyCount == 0
                ? "Conduct a risk analysis and configure PHI access policies to enforce minimum necessary access."
                : null);

        ComplianceSection administrativeSafeguards = BuildSection(
            sectionId: "§164.308",
            title: "Administrative Safeguards",
            controls: [admin_access, admin_audit, admin_contingency, admin_baa, admin_risk]);

        // ══════════════════════════════════════════════════════════════════
        // §164.310 — Physical Safeguards
        // ══════════════════════════════════════════════════════════════════

        ComplianceControl physical_facility = BuildControl(
            controlId: "§164.310(a)(1)",
            description: "Facility Access Controls — Limit physical access to electronic information systems and the facilities in which they are housed.",
            compliant: false,
            evidence: null,
            recommendation: "Implement facility access controls (badge readers, security cameras, visitor logs). This is an operational control that must be verified outside the software system.");

        ComplianceControl physical_workstation = BuildControl(
            controlId: "§164.310(b)",
            description: "Workstation Use — Policies and procedures for the proper use of workstations that access ePHI.",
            compliant: sessionTimeoutConfigured,
            evidence: sessionTimeoutConfigured
                ? $"Session lifetime configured at {sessionLifetimeHours} hours to limit unattended workstation exposure."
                : null,
            recommendation: !sessionTimeoutConfigured
                ? "Configure session timeouts to limit ePHI exposure on unattended workstations."
                : null);

        ComplianceControl physical_device = BuildControl(
            controlId: "§164.310(d)(1)",
            description: "Device and Media Controls — Policies for the receipt and removal of hardware and electronic media containing ePHI.",
            compliant: hasKeyEncryptionKey,
            evidence: hasKeyEncryptionKey
                ? "Data-at-rest encryption is configured (AES-256-GCM key encryption key present). Media disposal policies should be documented separately."
                : null,
            recommendation: !hasKeyEncryptionKey
                ? "Configure GATEKEEPER__Security__KeyEncryptionKey to encrypt ePHI at rest. Document media disposal procedures."
                : null);

        ComplianceSection physicalSafeguards = BuildSection(
            sectionId: "§164.310",
            title: "Physical Safeguards",
            controls: [physical_facility, physical_workstation, physical_device]);

        // ══════════════════════════════════════════════════════════════════
        // §164.312 — Technical Safeguards
        // ══════════════════════════════════════════════════════════════════

        ComplianceControl tech_access = BuildControl(
            controlId: "§164.312(a)(1)",
            description: "Access Control — Technical policies to allow access only to authorized persons or software programs.",
            compliant: policyCount > 0 && passwordPolicyMet,
            evidence: policyCount > 0 && passwordPolicyMet
                ? $"{policyCount} access control policies active. Password minimum length: {passwordMinLength} characters."
                : null,
            recommendation: policyCount == 0
                ? "Define access control policies for ePHI systems."
                : !passwordPolicyMet
                    ? $"Increase password minimum length to at least 12 characters (current: {passwordMinLength})."
                    : null);

        ComplianceControl tech_audit = BuildControl(
            controlId: "§164.312(b)",
            description: "Audit Controls — Hardware, software, and procedural mechanisms to record and examine activity in systems containing ePHI.",
            compliant: true,
            evidence: "Domain event publishing (IEventPublisher) captures all authentication, authorization, and data access events. Hash-chained audit log ensures tamper evidence.",
            recommendation: null);

        ComplianceControl tech_integrity = BuildControl(
            controlId: "§164.312(c)(1)",
            description: "Integrity — Policies to protect ePHI from improper alteration or destruction.",
            compliant: hasKeyEncryptionKey && activeSigningKeyCount > 0,
            evidence: hasKeyEncryptionKey && activeSigningKeyCount > 0
                ? $"Signing keys ({activeSigningKeyCount} active) provide integrity verification. Key encryption key protects key material at rest."
                : null,
            recommendation: !hasKeyEncryptionKey
                ? "Configure key encryption to protect signing key material integrity."
                : activeSigningKeyCount == 0
                    ? "Generate at least one active signing key for token and assertion integrity."
                    : null);

        ComplianceControl tech_transmission = BuildControl(
            controlId: "§164.312(e)(1)",
            description: "Transmission Security — Technical security measures to guard against unauthorized access to ePHI transmitted over electronic networks.",
            compliant: true,
            evidence: "TLS is enforced for all API endpoints. HSTS headers are set via SecurityHeadersMiddleware. Token encryption (JWE) is available for sensitive payloads.",
            recommendation: null);

        ComplianceControl tech_person_auth = BuildControl(
            controlId: "§164.312(d)",
            description: "Person or Entity Authentication — Procedures to verify that a person or entity seeking access is the one claimed.",
            compliant: passwordPolicyMet,
            evidence: passwordPolicyMet
                ? $"Password policy enforces minimum {passwordMinLength} characters. MFA is available. WebAuthn/FIDO2 supported for strong authentication."
                : null,
            recommendation: !passwordPolicyMet
                ? "Strengthen password policy to at least 12 characters minimum. Enable MFA for all users accessing ePHI."
                : null);

        ComplianceControl tech_emergency = BuildControl(
            controlId: "§164.312(a)(2)(ii)",
            description: "Emergency Access Procedure — Procedures for obtaining necessary ePHI during an emergency.",
            compliant: true,
            evidence: "Break-the-glass emergency access mechanism is available via IPhiAccessService. All emergency access events are audit-logged with mandatory reason.",
            recommendation: null);

        ComplianceSection technicalSafeguards = BuildSection(
            sectionId: "§164.312",
            title: "Technical Safeguards",
            controls: [tech_access, tech_audit, tech_integrity, tech_transmission, tech_person_auth, tech_emergency]);

        List<ComplianceSection> sections = [administrativeSafeguards, physicalSafeguards, technicalSafeguards];
        string overallStatus = DeriveOverallStatus(sections);
        string summary = BuildHipaaSummary(sections, overallStatus);

        await _eventPublisher.PublishAsync(new DomainEvent(
            Guid.NewGuid(),
            EventType.HipaaReportGenerated,
            tenantId,
            ActorType.System,
            null,
            nameof(ComplianceReport),
            ComplianceFramework.Hipaa.ToString(),
            DateTimeOffset.UtcNow,
            null,
            new Dictionary<string, object>
            {
                ["framework"] = ComplianceFramework.Hipaa.ToString(),
                ["overall_status"] = overallStatus
            }),
            ct);

        return new ComplianceReport(
            Framework: ComplianceFramework.Hipaa.ToString(),
            GeneratedAt: DateTimeOffset.UtcNow,
            OverallStatus: overallStatus,
            Sections: sections,
            Summary: summary);
    }

    /// <inheritdoc />
    public Task<IReadOnlyList<ComplianceFramework>> GetSupportedFrameworksAsync(CancellationToken ct)
    {
        IReadOnlyList<ComplianceFramework> supported = [ComplianceFramework.Hipaa];
        return Task.FromResult(supported);
    }

    // ── Private helpers ──────────────────────────────────────────────────

    private static ComplianceControl BuildControl(
        string controlId,
        string description,
        bool compliant,
        string? evidence,
        string? recommendation)
    {
        string status = compliant
            ? ComplianceControlStatus.Compliant.ToString()
            : ComplianceControlStatus.NonCompliant.ToString();

        return new ComplianceControl(
            ControlId: controlId,
            Description: description,
            Status: status,
            Evidence: evidence,
            Recommendation: recommendation);
    }

    private static ComplianceSection BuildSection(
        string sectionId,
        string title,
        List<ComplianceControl> controls)
    {
        string sectionStatus = DeriveAggregateControlStatus(controls);
        return new ComplianceSection(
            Id: sectionId,
            Title: title,
            Status: sectionStatus,
            Controls: controls);
    }

    private static string DeriveAggregateControlStatus(List<ComplianceControl> controls)
    {
        bool anyNonCompliant = controls.Any(c => c.Status == ComplianceControlStatus.NonCompliant.ToString());
        bool anyCompliant = controls.Any(c => c.Status == ComplianceControlStatus.Compliant.ToString());

        if (anyNonCompliant && anyCompliant)
            return ComplianceControlStatus.PartiallyCompliant.ToString();
        if (anyNonCompliant)
            return ComplianceControlStatus.NonCompliant.ToString();
        return ComplianceControlStatus.Compliant.ToString();
    }

    private static string DeriveOverallStatus(List<ComplianceSection> sections)
    {
        bool allCompliant = sections.All(s => s.Status == ComplianceControlStatus.Compliant.ToString());

        if (allCompliant)
            return ComplianceControlStatus.Compliant.ToString();
        return ComplianceControlStatus.PartiallyCompliant.ToString();
    }

    private static string BuildHipaaSummary(List<ComplianceSection> sections, string overallStatus)
    {
        int totalControls = sections.Sum(s => s.Controls.Count);
        int compliantControls = sections.SelectMany(s => s.Controls)
            .Count(c => c.Status == ComplianceControlStatus.Compliant.ToString());

        List<string> gaps = sections
            .SelectMany(s => s.Controls)
            .Where(c => c.Status == ComplianceControlStatus.NonCompliant.ToString())
            .Select(c => c.ControlId)
            .ToList();

        string gapText = gaps.Count > 0
            ? $" Gaps identified in controls: {string.Join(", ", gaps)}."
            : string.Empty;

        return $"HIPAA Security Rule evaluation completed. " +
               $"{compliantControls} of {totalControls} controls are compliant. " +
               $"Overall posture: {overallStatus}.{gapText}";
    }
}
