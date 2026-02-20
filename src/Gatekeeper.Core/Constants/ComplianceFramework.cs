namespace Gatekeeper.Core.Constants;

/// <summary>
/// Identifies a recognised compliance or regulatory framework for which
/// Gatekeeper can generate an evidence report.
/// </summary>
public enum ComplianceFramework
{
    /// <summary>
    /// Service Organization Control 2 — trust service criteria covering
    /// security, availability, processing integrity, confidentiality, and privacy.
    /// </summary>
    Soc2 = 0,

    /// <summary>
    /// ISO/IEC 27001 — international standard for information security management systems (ISMS).
    /// </summary>
    Iso27001 = 1,

    /// <summary>
    /// General Data Protection Regulation — EU regulation on personal data protection and privacy.
    /// </summary>
    Gdpr = 2,

    /// <summary>
    /// Health Insurance Portability and Accountability Act — US regulation protecting
    /// individually identifiable health information (PHI).
    /// </summary>
    Hipaa = 3
}
