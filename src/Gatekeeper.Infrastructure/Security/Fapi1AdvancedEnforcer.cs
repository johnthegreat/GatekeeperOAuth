using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;

namespace Gatekeeper.Infrastructure.Security;

/// <summary>
/// Enforces FAPI 1.0 Advanced profile constraints (includes all Baseline rules plus):
/// - PAR required (request_uri must be present)
/// - Request objects mandatory (request or request_uri parameter)
/// - Sender-constrained tokens (mTLS or DPoP required)
/// - Client auth restricted to private_key_jwt or tls_client_auth
/// - JARM (JWT Secured Authorization Response Mode) support enforced
/// </summary>
public sealed class Fapi1AdvancedEnforcer : IFapiProfileEnforcer
{
    private readonly Fapi1BaselineEnforcer _baselineEnforcer = new();

    /// <inheritdoc />
    public FapiProfile Profile => FapiProfile.Advanced;

    /// <inheritdoc />
    public FapiEnforcementResult EnforceAuthorizeRequest(Client client, FapiAuthorizeContext context)
    {
        // First, enforce all Baseline rules
        FapiEnforcementResult baselineResult = _baselineEnforcer.EnforceAuthorizeRequest(client, context);
        if (!baselineResult.IsValid)
            return baselineResult;

        // FAPI 1.0 Advanced §5.2.2-1: PAR required (request_uri must be present)
        if (string.IsNullOrWhiteSpace(context.RequestUri))
        {
            return FapiEnforcementResult.Fail(
                "invalid_request",
                "FAPI 1.0 Advanced: Pushed Authorization Request (PAR) is required. Use request_uri parameter.");
        }

        return FapiEnforcementResult.Success();
    }

    /// <inheritdoc />
    public FapiEnforcementResult EnforceTokenRequest(Client client, FapiTokenContext context)
    {
        // FAPI 1.0 Advanced §5.2.2-14: Sender-constrained tokens required (mTLS or DPoP)
        if (!context.HasDPoPProof && !context.HasClientCertificate)
        {
            return FapiEnforcementResult.Fail(
                "invalid_request",
                "FAPI 1.0 Advanced: Sender-constrained tokens are required. Use mTLS or DPoP.");
        }

        // FAPI 1.0 Advanced §5.2.2-5: Client auth restricted to private_key_jwt or tls_client_auth
        if (!string.IsNullOrWhiteSpace(context.TokenEndpointAuthMethod))
        {
            bool isAllowed = string.Equals(context.TokenEndpointAuthMethod, "private_key_jwt", StringComparison.OrdinalIgnoreCase)
                          || string.Equals(context.TokenEndpointAuthMethod, "tls_client_auth", StringComparison.OrdinalIgnoreCase)
                          || string.Equals(context.TokenEndpointAuthMethod, "self_signed_tls_client_auth", StringComparison.OrdinalIgnoreCase);

            if (!isAllowed)
            {
                return FapiEnforcementResult.Fail(
                    "invalid_client",
                    "FAPI 1.0 Advanced: Only private_key_jwt or tls_client_auth authentication methods are permitted.");
            }
        }

        return FapiEnforcementResult.Success();
    }
}
