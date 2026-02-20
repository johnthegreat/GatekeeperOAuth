using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Gatekeeper.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class SeedFeatureFlags : Migration
    {
        // Deterministic GUIDs for idempotent seed data.
        // Generated once; used in both Up (insert) and Down (delete).
        private static readonly (Guid Id, string Key, string Description)[] Seeds =
        [
            // ── Protocols ────────────────────────────────────────────
            (Guid.Parse("a0000001-0000-0000-0000-000000000001"), "protocol.scim",           "SCIM 2.0 provisioning (RFC 7644)"),
            (Guid.Parse("a0000001-0000-0000-0000-000000000002"), "protocol.saml",           "SAML 2.0 single sign-on"),
            (Guid.Parse("a0000001-0000-0000-0000-000000000003"), "protocol.ws_federation",  "WS-Federation passive requestor profile"),
            (Guid.Parse("a0000001-0000-0000-0000-000000000004"), "protocol.ws_trust",       "WS-Trust active requestor profile"),
            (Guid.Parse("a0000001-0000-0000-0000-000000000005"), "protocol.ldap",           "LDAP directory integration"),
            (Guid.Parse("a0000001-0000-0000-0000-000000000006"), "protocol.cas",            "CAS (Central Authentication Service) protocol"),
            (Guid.Parse("a0000001-0000-0000-0000-000000000007"), "protocol.dcr",            "OAuth 2.0 Dynamic Client Registration (RFC 7591)"),
            (Guid.Parse("a0000001-0000-0000-0000-000000000008"), "protocol.ciba",           "Client-Initiated Backchannel Authentication (CIBA)"),
            (Guid.Parse("a0000001-0000-0000-0000-000000000009"), "protocol.uma",            "User-Managed Access 2.0 (UMA)"),

            // ── Auth Methods ─────────────────────────────────────────
            (Guid.Parse("a0000002-0000-0000-0000-000000000001"), "auth.webauthn",           "WebAuthn / FIDO2 passwordless authentication"),
            (Guid.Parse("a0000002-0000-0000-0000-000000000002"), "auth.sms_otp",            "SMS one-time password authentication"),
            (Guid.Parse("a0000002-0000-0000-0000-000000000003"), "auth.passwordless",       "Passwordless magic-link authentication"),
            (Guid.Parse("a0000002-0000-0000-0000-000000000004"), "auth.smartcard",          "Smart card / certificate-based authentication"),

            // ── Enterprise ───────────────────────────────────────────
            (Guid.Parse("a0000003-0000-0000-0000-000000000001"), "enterprise.hris",         "HRIS (Human Resource Information System) integration"),
            (Guid.Parse("a0000003-0000-0000-0000-000000000002"), "enterprise.cloud_iam",    "Cloud IAM provider integration (AWS IAM, Azure AD, GCP)"),
            (Guid.Parse("a0000003-0000-0000-0000-000000000003"), "enterprise.service_mesh", "Service mesh integration (Istio, Envoy, Consul)"),
            (Guid.Parse("a0000003-0000-0000-0000-000000000004"), "enterprise.replication",  "Multi-node replication and cluster synchronization"),
            (Guid.Parse("a0000003-0000-0000-0000-000000000005"), "enterprise.multi_region", "Multi-region deployment and geo-routing"),
            (Guid.Parse("a0000003-0000-0000-0000-000000000006"), "enterprise.threat_intel", "Threat intelligence feed integration"),
            (Guid.Parse("a0000003-0000-0000-0000-000000000007"), "enterprise.impersonation","Admin impersonation of user sessions"),

            // ── Features ─────────────────────────────────────────────
            (Guid.Parse("a0000004-0000-0000-0000-000000000001"), "feature.flow_designer",   "Visual authentication flow designer"),
            (Guid.Parse("a0000004-0000-0000-0000-000000000002"), "feature.form_builder",    "Custom form builder for login/registration pages"),
            (Guid.Parse("a0000004-0000-0000-0000-000000000003"), "feature.scripting",       "Server-side scripting engine for custom logic"),
            (Guid.Parse("a0000004-0000-0000-0000-000000000004"), "feature.migration",       "Identity data migration toolkit"),
            (Guid.Parse("a0000004-0000-0000-0000-000000000005"), "feature.compliance",      "Compliance reporting and audit tools"),
        ];

        private static readonly DateTime SeedTimestamp = new(2026, 2, 19, 0, 0, 0, DateTimeKind.Utc);

        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            foreach (var (id, key, description) in Seeds)
            {
                migrationBuilder.InsertData(
                    table: "feature_flags",
                    schema: "public",
                    columns: ["Id", "Key", "IsEnabled", "TenantId", "RolloutPercentage", "Description", "CreatedAt", "UpdatedAt"],
                    values: new object?[] { id, key, true, null, null, description, SeedTimestamp, null });
            }
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            foreach (var (id, _, _) in Seeds)
            {
                migrationBuilder.DeleteData(
                    table: "feature_flags",
                    schema: "public",
                    keyColumn: "Id",
                    keyValue: id);
            }
        }
    }
}
