using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Enforces FAPI CIBA profile constraints on backchannel authentication requests.
/// Extends FAPI enforcement specifically for the CIBA flow.
/// </summary>
public interface IFapiCibaEnforcer
{
    /// <summary>
    /// Enforces FAPI CIBA constraints on a backchannel authentication request.
    /// </summary>
    FapiEnforcementResult EnforceCibaRequest(Client client, FapiCibaContext context);
}
