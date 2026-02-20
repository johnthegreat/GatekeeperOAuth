using Gatekeeper.Server.Configuration;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// OIDC Discovery endpoint (RFC 8414 / OpenID Connect Discovery 1.0).
/// GET /.well-known/openid-configuration
/// </summary>
[ApiController]
public sealed class DiscoveryController : ControllerBase
{
    private readonly ServerOptions _serverOptions;

    public DiscoveryController(IOptions<ServerOptions> serverOptions)
    {
        _serverOptions = serverOptions.Value;
    }

    /// <summary>
    /// Returns the OpenID Provider Configuration Information document.
    /// </summary>
    [HttpGet("/.well-known/openid-configuration")]
    [Produces("application/json")]
    public IActionResult GetConfiguration()
    {
        string issuer = _serverOptions.Issuer.TrimEnd('/');

        var discovery = new Dictionary<string, object>
        {
            ["issuer"] = issuer,
            ["authorization_endpoint"] = $"{issuer}/connect/authorize",
            ["token_endpoint"] = $"{issuer}/connect/token",
            ["userinfo_endpoint"] = $"{issuer}/connect/userinfo",
            ["end_session_endpoint"] = $"{issuer}/connect/end-session",
            ["revocation_endpoint"] = $"{issuer}/connect/revoke",
            ["introspection_endpoint"] = $"{issuer}/connect/introspect",
            ["device_authorization_endpoint"] = $"{issuer}/connect/device_authorization", // RFC 8628
            ["pushed_authorization_request_endpoint"] = $"{issuer}/connect/par", // RFC 9126
            ["jwks_uri"] = $"{issuer}/.well-known/jwks",
            ["check_session_iframe"] = $"{issuer}/connect/checksession",

            // Supported features
            // CIBA (OpenID Connect CIBA Core 1.0)
            ["backchannel_authentication_endpoint"] = $"{issuer}/connect/ciba",
            ["backchannel_token_delivery_modes_supported"] = new[] { "poll", "ping", "push" },
            ["backchannel_authentication_request_signing_alg_values_supported"] = new[] { "ES256", "RS256" },
            ["backchannel_user_code_parameter_supported"] = true,

            ["grant_types_supported"] = new[]
            {
                "client_credentials",
                "authorization_code",
                "refresh_token",
                "urn:ietf:params:oauth:grant-type:token-exchange",
                "urn:ietf:params:oauth:grant-type:device_code", // RFC 8628
                "urn:ietf:params:oauth:grant-type:jwt-bearer", // RFC 7523
                "urn:openid:params:grant-type:ciba", // CIBA
                "urn:ietf:params:oauth:grant-type:uma-ticket" // UMA 2.0
            },
            ["token_endpoint_auth_methods_supported"] = new[]
            {
                "client_secret_basic",
                "client_secret_post",
                "private_key_jwt" // RFC 7523 §2.2
            },
            ["response_types_supported"] = new[] { "code", "token" },
            ["subject_types_supported"] = new[] { "public", "pairwise" },
            ["id_token_signing_alg_values_supported"] = new[] { "ES256", "RS256" },
            ["token_endpoint_auth_signing_alg_values_supported"] = new[] { "ES256", "RS256" },
            ["scopes_supported"] = new[] { "openid", "profile", "email", "offline_access" },
            ["claims_supported"] = new[]
            {
                "sub", "name", "preferred_username", "email", "email_verified",
                "iss", "aud", "exp", "iat", "auth_time", "nonce", "at_hash"
            },
            ["code_challenge_methods_supported"] = new[] { "S256", "plain" },
            ["prompt_values_supported"] = new[] { "none", "login", "consent" },

            // RFC 7009 revocation
            ["revocation_endpoint_auth_methods_supported"] = new[]
            {
                "client_secret_basic",
                "client_secret_post"
            },

            // RFC 7662 introspection
            ["introspection_endpoint_auth_methods_supported"] = new[]
            {
                "client_secret_basic",
                "client_secret_post"
            },

            // RFC 9207 issuer identification
            ["authorization_response_iss_parameter_supported"] = true,

            // OIDC Back-Channel Logout (RFC 8959)
            ["backchannel_logout_supported"] = true,
            ["backchannel_logout_session_supported"] = true,

            // OIDC Front-Channel Logout
            ["frontchannel_logout_supported"] = true,
            ["frontchannel_logout_session_supported"] = true,

            // DPoP (RFC 9449)
            ["dpop_signing_alg_values_supported"] = new[] { "ES256", "RS256" },

            // Dynamic Client Registration (RFC 7591)
            ["registration_endpoint"] = $"{issuer}/connect/register",

            // RFC 9396: Rich Authorization Requests (RAR)
            ["authorization_details_types_supported"] = new[] { "payment_initiation", "account_information", "openid_credential" },
            ["require_pushed_authorization_requests"] = false,

            // RFC 8705: Mutual TLS certificate-bound access tokens
            ["tls_client_certificate_bound_access_tokens"] = true,
            ["mtls_endpoint_aliases"] = new Dictionary<string, object>
            {
                ["token_endpoint"] = $"{issuer}/connect/token",
                ["revocation_endpoint"] = $"{issuer}/connect/revoke",
                ["introspection_endpoint"] = $"{issuer}/connect/introspect",
                ["device_authorization_endpoint"] = $"{issuer}/connect/device_authorization",
                ["pushed_authorization_request_endpoint"] = $"{issuer}/connect/par"
            },

            // FAPI 2.0 Grant Management
            ["grant_management_endpoint"] = $"{issuer}/connect/grants",
            ["grant_management_action_required"] = false,

            // FAPI profiles supported
            ["fapi_profiles_supported"] = new[] { "fapi1_baseline", "fapi1_advanced", "fapi2_security" },

            // UMA 2.0
            ["uma2_resource_registration_endpoint"] = $"{issuer}/uma/resource_set",
            ["uma2_permission_endpoint"] = $"{issuer}/uma/permission",
            ["uma_claims_interaction_endpoint"] = $"{issuer}/uma/claims",

            // CAS Protocol
            ["cas_login_endpoint"] = $"{issuer}/cas/login",
            ["cas_validate_endpoint"] = $"{issuer}/cas/serviceValidate",
            ["cas_validate_v3_endpoint"] = $"{issuer}/cas/p3/serviceValidate",

            // WS-Federation
            ["wsfed_endpoint"] = $"{issuer}/wsfed",
            ["wsfed_metadata_endpoint"] = $"{issuer}/wsfed/metadata",

            // WS-Trust
            ["ws_trust_endpoint"] = $"{issuer}/ws-trust/sts",

            // RADIUS
            ["radius_enabled"] = true,
            ["radius_port"] = 1812,

            // Protocol Adapter Management
            ["protocol_management_endpoint"] = $"{issuer}/api/v1/admin/protocols",
            ["protocols_supported"] = new[] { "kerberos", "smartcard", "cas", "wsfed", "wstrust", "radius" }
        };

        return Ok(discovery);
    }
}
