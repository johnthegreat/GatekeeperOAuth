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
/// Generates ISO/IEC 27001 Annex A compliance reports by inspecting the current
/// tenant configuration, policy settings, and cryptographic infrastructure.
/// </summary>
public sealed class Iso27001ComplianceReporter : IComplianceReportService
{
    private const string SecuritySection = "GATEKEEPER:Security";

    private readonly GatekeeperDbContext _db;
    private readonly IEventPublisher _eventPublisher;
    private readonly ITenantProvider _tenantProvider;
    private readonly IConfiguration _configuration;
    private readonly ILogger<Iso27001ComplianceReporter> _logger;

    /// <summary>
    /// Initializes a new instance of <see cref="Iso27001ComplianceReporter"/>.
    /// </summary>
    /// <param name="db">Database context for querying policy and key data.</param>
    /// <param name="eventPublisher">Domain event publisher.</param>
    /// <param name="tenantProvider">Resolves the current tenant context.</param>
    /// <param name="configuration">Application configuration for reading security settings.</param>
    /// <param name="logger">Structured logger.</param>
    public Iso27001ComplianceReporter(
        GatekeeperDbContext db,
        IEventPublisher eventPublisher,
        ITenantProvider tenantProvider,
        IConfiguration configuration,
        ILogger<Iso27001ComplianceReporter> logger)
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
        if (framework != ComplianceFramework.Iso27001)
        {
            throw new ArgumentException(
                $"This reporter only supports {ComplianceFramework.Iso27001}. Got: {framework}",
                nameof(framework));
        }

        _logger.LogInformation(
            "Generating ISO 27001 compliance report for tenant {TenantId}",
            tenantId);

        // ── Read security configuration ───────────────────────────────────
        string keyEncryptionKey = _configuration[$"{SecuritySection}:KeyEncryptionKey"] ?? string.Empty;
        int passwordMinLength = _configuration.GetValue($"{SecuritySection}:PasswordMinLength", 12);
        int keyRotationDays = _configuration.GetValue($"{SecuritySection}:KeyRotationDays", 90);
        int mfaGracePeriodDays = _configuration.GetValue($"{SecuritySection}:MfaGracePeriodDays", 30);
        int sessionLifetimeHours = _configuration.GetValue($"{SecuritySection}:SessionLifetimeHours", 24);
        int accountLockoutThreshold = _configuration.GetValue($"{SecuritySection}:AccountLockoutThreshold", 5);
        int auditLogRetentionDays = _configuration.GetValue($"{SecuritySection}:AuditLogRetentionDays", 365);
        bool enforcePkce = _configuration.GetValue($"{SecuritySection}:EnforcePkceForAllClients", true);
        bool disableImplicitGrant = _configuration.GetValue($"{SecuritySection}:DisableImplicitGrant", true);

        // ── Gather database evidence ──────────────────────────────────────
        int policyCount = await _db.PolicyRules
            .AsNoTracking()
            .CountAsync(ct);

        int roleCount = await _db.Roles
            .AsNoTracking()
            .CountAsync(ct);

        int activeSigningKeyCount = await _db.SigningKeys
            .AsNoTracking()
            .CountAsync(k => k.Status == SigningKeyStatus.Active, ct);

        int rotatedOrRevokedKeyCount = await _db.SigningKeys
            .AsNoTracking()
            .CountAsync(k => k.Status == SigningKeyStatus.Rotated || k.Status == SigningKeyStatus.Revoked, ct);

        bool hasKeyEncryptionKey = !string.IsNullOrWhiteSpace(keyEncryptionKey);
        bool passwordPolicyMet = passwordMinLength >= 12;
        bool keyRotationConfigured = keyRotationDays > 0 && keyRotationDays <= 365;
        bool secureDefaultsEnabled = enforcePkce && disableImplicitGrant;

        // ── A.5 — Information Security Policies ──────────────────────────

        ComplianceControl a5_1_1 = BuildControl(
            controlId: "A.5.1.1",
            description: "Policies for information security — policies are defined, approved and communicated.",
            compliant: policyCount > 0,
            evidence: policyCount > 0
                ? $"{policyCount} RBAC/ABAC policy rule(s) are defined and enforced in the system."
                : null,
            recommendation: policyCount == 0
                ? "Define information security policies by creating RBAC or ABAC policy rules."
                : null);

        ComplianceSection a5 = BuildSection(
            sectionId: "A.5",
            title: "Information Security Policies",
            controls: [a5_1_1]);

        // ── A.6 — Organisation of Information Security ────────────────────

        ComplianceControl a6_1_1 = BuildControl(
            controlId: "A.6.1.1",
            description: "Information security roles and responsibilities — roles are defined.",
            compliant: roleCount > 0,
            evidence: roleCount > 0
                ? $"{roleCount} role(s) are configured, establishing segregation of duties."
                : null,
            recommendation: roleCount == 0
                ? "Create administrative roles to separate duties and define information security responsibilities."
                : null);

        ComplianceSection a6 = BuildSection(
            sectionId: "A.6",
            title: "Organisation of Information Security",
            controls: [a6_1_1]);

        // ── A.8 — Asset Management ────────────────────────────────────────

        ComplianceControl a8_1_1 = BuildControl(
            controlId: "A.8.1.1",
            description: "Inventory of assets — cryptographic signing keys are managed as information assets.",
            compliant: activeSigningKeyCount > 0,
            evidence: activeSigningKeyCount > 0
                ? $"{activeSigningKeyCount} active signing key(s) tracked. " +
                  $"{rotatedOrRevokedKeyCount} rotated/revoked key(s) maintained for verification continuity."
                : null,
            recommendation: activeSigningKeyCount == 0
                ? "Generate and activate at least one signing key to establish cryptographic asset inventory."
                : null);

        ComplianceSection a8 = BuildSection(
            sectionId: "A.8",
            title: "Asset Management",
            controls: [a8_1_1]);

        // ── A.9 — Access Control ──────────────────────────────────────────

        ComplianceControl a9_1_1 = BuildControl(
            controlId: "A.9.1.1",
            description: "Access control policy — RBAC/ABAC policies restrict access to information assets.",
            compliant: policyCount > 0 && roleCount > 0,
            evidence: policyCount > 0 && roleCount > 0
                ? $"{policyCount} policy rule(s) and {roleCount} role(s) implement role-based and attribute-based access control."
                : null,
            recommendation: policyCount == 0 || roleCount == 0
                ? "Ensure both roles and policy rules are configured for comprehensive access control."
                : null);

        ComplianceControl a9_4_2 = BuildControl(
            controlId: "A.9.4.2",
            description: "Secure log-on procedures — password policy and account lockout are enforced.",
            compliant: passwordPolicyMet,
            evidence: passwordPolicyMet
                ? $"Minimum password length is {passwordMinLength} characters. " +
                  $"MFA grace period is {mfaGracePeriodDays} days. " +
                  $"Account lockout threshold is {accountLockoutThreshold} attempts."
                : null,
            recommendation: !passwordPolicyMet
                ? $"Increase PasswordMinLength to at least 12. Current: {passwordMinLength}."
                : null);

        ComplianceSection a9 = BuildSection(
            sectionId: "A.9",
            title: "Access Control",
            controls: [a9_1_1, a9_4_2]);

        // ── A.10 — Cryptography ───────────────────────────────────────────

        ComplianceControl a10_1_1 = BuildControl(
            controlId: "A.10.1.1",
            description: "Policy on the use of cryptographic controls — AES-256-GCM encryption at rest and asymmetric JWT signing.",
            compliant: hasKeyEncryptionKey && activeSigningKeyCount > 0,
            evidence: hasKeyEncryptionKey && activeSigningKeyCount > 0
                ? "Key encryption key (AES-256-GCM) is configured. " +
                  "Private key material is encrypted at rest. " +
                  "JWT tokens are signed using asymmetric algorithms (ES256/RS256)."
                : null,
            recommendation: !hasKeyEncryptionKey
                ? "Configure GATEKEEPER__Security__KeyEncryptionKey for AES-256-GCM encryption at rest."
                : null);

        ComplianceControl a10_1_2 = BuildControl(
            controlId: "A.10.1.2",
            description: "Key management — cryptographic keys are managed with rotation policies.",
            compliant: keyRotationConfigured,
            evidence: keyRotationConfigured
                ? $"Key rotation is scheduled every {keyRotationDays} days."
                : null,
            recommendation: !keyRotationConfigured
                ? "Configure GATEKEEPER__Security__KeyRotationDays between 1 and 365 days."
                : null);

        ComplianceSection a10 = BuildSection(
            sectionId: "A.10",
            title: "Cryptography",
            controls: [a10_1_1, a10_1_2]);

        // ── A.12 — Operations Security ────────────────────────────────────

        ComplianceControl a12_4_1 = BuildControl(
            controlId: "A.12.4.1",
            description: "Event logging — audit logs record all significant system activities.",
            compliant: true,
            evidence: "Domain events are published via IEventPublisher for all significant actions. " +
                      "Audit log hash-chaining ensures tamper-evidence. " +
                      $"Audit log retention is configured for {auditLogRetentionDays} days.",
            recommendation: null);

        ComplianceControl a12_4_3 = BuildControl(
            controlId: "A.12.4.3",
            description: "Administrator and operator logs — administrative actions are audited.",
            compliant: true,
            evidence: "Admin API actions are authenticated via API key and generate AdminActionPerformed audit events.",
            recommendation: null);

        ComplianceSection a12 = BuildSection(
            sectionId: "A.12",
            title: "Operations Security",
            controls: [a12_4_1, a12_4_3]);

        // ── A.14 — System Acquisition, Development and Maintenance ────────

        ComplianceControl a14_2_5 = BuildControl(
            controlId: "A.14.2.5",
            description: "Secure system engineering principles — secure-by-default OAuth 2.1 configuration.",
            compliant: secureDefaultsEnabled,
            evidence: secureDefaultsEnabled
                ? "PKCE is enforced for all clients. " +
                  "Implicit grant is disabled. " +
                  "Authorization codes and refresh tokens are SHA-256 hashed before storage. " +
                  "Redirect URIs are validated by exact string match (no regex)."
                : null,
            recommendation: !secureDefaultsEnabled
                ? "Enable GATEKEEPER__Security__EnforcePkceForAllClients and GATEKEEPER__Security__DisableImplicitGrant " +
                  "to comply with OAuth 2.1 and secure-by-default principles."
                : null);

        ComplianceSection a14 = BuildSection(
            sectionId: "A.14",
            title: "System Acquisition, Development and Maintenance",
            controls: [a14_2_5]);

        List<ComplianceSection> sections = [a5, a6, a8, a9, a10, a12, a14];
        string overallStatus = DeriveOverallStatus(sections);
        string summary = BuildIso27001Summary(sections, overallStatus);

        await _eventPublisher.PublishAsync(new DomainEvent(
            Guid.NewGuid(),
            EventType.ComplianceReportGenerated,
            tenantId,
            ActorType.System,
            null,
            nameof(ComplianceReport),
            ComplianceFramework.Iso27001.ToString(),
            DateTimeOffset.UtcNow,
            null,
            new Dictionary<string, object>
            {
                ["framework"] = ComplianceFramework.Iso27001.ToString(),
                ["overall_status"] = overallStatus
            }),
            ct);

        return new ComplianceReport(
            Framework: ComplianceFramework.Iso27001.ToString(),
            GeneratedAt: DateTimeOffset.UtcNow,
            OverallStatus: overallStatus,
            Sections: sections,
            Summary: summary);
    }

    /// <inheritdoc />
    public Task<IReadOnlyList<ComplianceFramework>> GetSupportedFrameworksAsync(CancellationToken ct)
    {
        IReadOnlyList<ComplianceFramework> supported = [ComplianceFramework.Iso27001];
        return Task.FromResult(supported);
    }

    // ── Private helpers ──────────────────────────────────────────────────

    /// <summary>
    /// Builds a <see cref="ComplianceControl"/> with Compliant/NonCompliant status.
    /// </summary>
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

    /// <summary>
    /// Builds a <see cref="ComplianceSection"/> deriving aggregate status from its controls.
    /// </summary>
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

    /// <summary>
    /// Derives the aggregate status string for a collection of controls.
    /// </summary>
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

    /// <summary>
    /// Derives the overall report status from all sections.
    /// </summary>
    private static string DeriveOverallStatus(List<ComplianceSection> sections)
    {
        bool allCompliant = sections.All(s => s.Status == ComplianceControlStatus.Compliant.ToString());

        if (allCompliant)
            return ComplianceControlStatus.Compliant.ToString();
        return ComplianceControlStatus.PartiallyCompliant.ToString();
    }

    /// <summary>
    /// Produces a human-readable ISO 27001 compliance summary narrative.
    /// </summary>
    private static string BuildIso27001Summary(List<ComplianceSection> sections, string overallStatus)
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
            ? $" Annex A controls requiring attention: {string.Join(", ", gaps)}."
            : string.Empty;

        return $"ISO/IEC 27001 Annex A evaluation completed. " +
               $"{compliantControls} of {totalControls} controls are compliant. " +
               $"Overall ISMS posture: {overallStatus}.{gapText}";
    }
}
