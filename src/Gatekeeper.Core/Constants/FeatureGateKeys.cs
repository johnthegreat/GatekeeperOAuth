namespace Gatekeeper.Core.Constants;

/// <summary>
/// Well-known feature gate keys for runtime feature toggling.
/// Keys use dot-notation lowercase namespacing by convention.
/// Used with <c>[FeatureGate]</c> attribute to gate HTTP endpoints.
/// </summary>
public static class FeatureGateKeys
{
    // ── Protocols ────────────────────────────────────────────────

    /// <summary>SCIM 2.0 provisioning (RFC 7644).</summary>
    public const string Scim = "protocol.scim";

    /// <summary>SAML 2.0 single sign-on.</summary>
    public const string Saml = "protocol.saml";

    /// <summary>WS-Federation passive requestor profile.</summary>
    public const string WsFederation = "protocol.ws_federation";

    /// <summary>WS-Trust active requestor profile.</summary>
    public const string WsTrust = "protocol.ws_trust";

    /// <summary>LDAP directory integration.</summary>
    public const string Ldap = "protocol.ldap";

    /// <summary>CAS (Central Authentication Service) protocol.</summary>
    public const string Cas = "protocol.cas";

    /// <summary>OAuth 2.0 Dynamic Client Registration (RFC 7591).</summary>
    public const string Dcr = "protocol.dcr";

    /// <summary>Client-Initiated Backchannel Authentication (CIBA).</summary>
    public const string Ciba = "protocol.ciba";

    /// <summary>User-Managed Access 2.0 (UMA).</summary>
    public const string Uma = "protocol.uma";

    // ── Auth Methods ─────────────────────────────────────────────

    /// <summary>WebAuthn / FIDO2 passwordless authentication.</summary>
    public const string AuthWebAuthn = "auth.webauthn";

    /// <summary>SMS one-time password authentication.</summary>
    public const string AuthSmsOtp = "auth.sms_otp";

    /// <summary>Passwordless magic-link authentication.</summary>
    public const string AuthPasswordless = "auth.passwordless";

    /// <summary>Smart card / certificate-based authentication.</summary>
    public const string AuthSmartCard = "auth.smartcard";

    // ── Enterprise ───────────────────────────────────────────────

    /// <summary>HRIS (Human Resource Information System) integration.</summary>
    public const string Hris = "enterprise.hris";

    /// <summary>Cloud IAM provider integration (AWS IAM, Azure AD, GCP).</summary>
    public const string CloudIam = "enterprise.cloud_iam";

    /// <summary>Service mesh integration (Istio, Envoy, Consul).</summary>
    public const string ServiceMesh = "enterprise.service_mesh";

    /// <summary>Multi-node replication and cluster synchronization.</summary>
    public const string Replication = "enterprise.replication";

    /// <summary>Multi-region deployment and geo-routing.</summary>
    public const string MultiRegion = "enterprise.multi_region";

    /// <summary>Threat intelligence feed integration.</summary>
    public const string ThreatIntel = "enterprise.threat_intel";

    /// <summary>Admin impersonation of user sessions.</summary>
    public const string Impersonation = "enterprise.impersonation";

    // ── Features ─────────────────────────────────────────────────

    /// <summary>Visual authentication flow designer.</summary>
    public const string FlowDesigner = "feature.flow_designer";

    /// <summary>Custom form builder for login/registration pages.</summary>
    public const string FormBuilder = "feature.form_builder";

    /// <summary>Server-side scripting engine for custom logic.</summary>
    public const string Scripting = "feature.scripting";

    /// <summary>Identity data migration toolkit.</summary>
    public const string Migration = "feature.migration";

    /// <summary>Compliance reporting and audit tools.</summary>
    public const string Compliance = "feature.compliance";
}
