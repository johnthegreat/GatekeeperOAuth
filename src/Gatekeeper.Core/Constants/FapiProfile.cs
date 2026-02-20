namespace Gatekeeper.Core.Constants;

/// <summary>
/// Financial-grade API (FAPI) security profile level assigned to a client.
/// </summary>
public enum FapiProfile
{
    /// <summary>No FAPI profile — standard OAuth 2.0 / OIDC behavior.</summary>
    None,

    /// <summary>FAPI 1.0 Baseline — PKCE S256, no implicit, s_hash in ID tokens.</summary>
    Baseline,

    /// <summary>FAPI 1.0 Advanced — PAR required, JARM, request objects mandatory, sender-constrained tokens.</summary>
    Advanced,

    /// <summary>FAPI 2.0 Security Profile — Grant Management, RAR required, DPoP/mTLS mandatory.</summary>
    Fapi2
}
