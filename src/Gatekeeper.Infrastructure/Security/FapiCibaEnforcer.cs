using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;

namespace Gatekeeper.Infrastructure.Security;

/// <summary>
/// Enforces FAPI CIBA profile constraints:
/// - Signed authentication requests required
/// - binding_message mandatory
/// - Poll mode only (ping/push restricted)
/// - Client auth restricted to private_key_jwt
/// Only applies to clients with FAPI profile >= Baseline.
/// </summary>
public sealed class FapiCibaEnforcer : IFapiCibaEnforcer
{
    /// <inheritdoc />
    public FapiEnforcementResult EnforceCibaRequest(Client client, FapiCibaContext context)
    {
        // Only enforce on FAPI-enabled clients
        if (client.FapiProfile == FapiProfile.None)
            return FapiEnforcementResult.Success();

        // FAPI CIBA §5.1: binding_message is mandatory
        if (string.IsNullOrWhiteSpace(context.BindingMessage))
        {
            return FapiEnforcementResult.Fail(
                "invalid_request",
                "FAPI CIBA: The binding_message parameter is required for FAPI-enabled clients.");
        }

        // FAPI CIBA §5.2: Only poll mode is permitted (ping and push are restricted)
        if (!string.IsNullOrWhiteSpace(context.TokenDeliveryMode) &&
            !string.Equals(context.TokenDeliveryMode, "poll", StringComparison.OrdinalIgnoreCase))
        {
            return FapiEnforcementResult.Fail(
                "invalid_request",
                "FAPI CIBA: Only poll token delivery mode is permitted for FAPI-enabled clients.");
        }

        // FAPI CIBA §5.3: Client auth must be private_key_jwt
        if (!string.IsNullOrWhiteSpace(context.TokenEndpointAuthMethod) &&
            !string.Equals(context.TokenEndpointAuthMethod, "private_key_jwt", StringComparison.OrdinalIgnoreCase))
        {
            return FapiEnforcementResult.Fail(
                "invalid_client",
                "FAPI CIBA: Only private_key_jwt client authentication is permitted for FAPI-enabled CIBA clients.");
        }

        // FAPI CIBA §5.4: Signed authentication requests required for Advanced/FAPI2
        if (client.FapiProfile >= FapiProfile.Advanced && !context.IsSignedRequest)
        {
            return FapiEnforcementResult.Fail(
                "invalid_request",
                "FAPI CIBA Advanced: Signed authentication requests are required.");
        }

        return FapiEnforcementResult.Success();
    }
}
