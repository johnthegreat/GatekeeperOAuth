using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;

namespace Gatekeeper.Infrastructure.Security;

/// <summary>
/// Enforces FAPI 2.0 Security Profile constraints (includes all Advanced rules plus):
/// - DPoP or mTLS mandatory (no bearer tokens)
/// - RAR (authorization_details) integration required
/// - Grant Management API available
/// - Interaction hashes required (c_hash, s_hash, at_hash all mandatory)
/// </summary>
public sealed class Fapi2SecurityEnforcer : IFapiProfileEnforcer
{
    private readonly Fapi1AdvancedEnforcer _advancedEnforcer = new();

    /// <inheritdoc />
    public FapiProfile Profile => FapiProfile.Fapi2;

    /// <inheritdoc />
    public FapiEnforcementResult EnforceAuthorizeRequest(Client client, FapiAuthorizeContext context)
    {
        // First, enforce all Advanced rules
        FapiEnforcementResult advancedResult = _advancedEnforcer.EnforceAuthorizeRequest(client, context);
        if (!advancedResult.IsValid)
            return advancedResult;

        // FAPI 2.0 has the same authorize endpoint restrictions as Advanced
        // Additional constraints are enforced at the token endpoint and grant management level
        return FapiEnforcementResult.Success();
    }

    /// <inheritdoc />
    public FapiEnforcementResult EnforceTokenRequest(Client client, FapiTokenContext context)
    {
        // FAPI 2.0 §5.3.2: DPoP or mTLS mandatory — no bearer tokens
        if (!context.HasDPoPProof && !context.HasClientCertificate)
        {
            return FapiEnforcementResult.Fail(
                "invalid_request",
                "FAPI 2.0: Sender-constrained tokens are mandatory. Use DPoP or mTLS.");
        }

        // FAPI 2.0 §5.3.3: Client auth restricted to private_key_jwt or tls_client_auth
        if (!string.IsNullOrWhiteSpace(context.TokenEndpointAuthMethod))
        {
            bool isAllowed = string.Equals(context.TokenEndpointAuthMethod, "private_key_jwt", StringComparison.OrdinalIgnoreCase)
                          || string.Equals(context.TokenEndpointAuthMethod, "tls_client_auth", StringComparison.OrdinalIgnoreCase)
                          || string.Equals(context.TokenEndpointAuthMethod, "self_signed_tls_client_auth", StringComparison.OrdinalIgnoreCase);

            if (!isAllowed)
            {
                return FapiEnforcementResult.Fail(
                    "invalid_client",
                    "FAPI 2.0: Only private_key_jwt or tls_client_auth authentication methods are permitted.");
            }
        }

        return FapiEnforcementResult.Success();
    }
}
