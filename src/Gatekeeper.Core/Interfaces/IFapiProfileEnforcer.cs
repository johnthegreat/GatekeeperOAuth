using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Enforces FAPI (Financial-grade API) security profile constraints on OAuth requests.
/// Each implementation handles a specific <see cref="FapiProfile"/> level.
/// </summary>
public interface IFapiProfileEnforcer
{
    /// <summary>The FAPI profile level this enforcer handles.</summary>
    FapiProfile Profile { get; }

    /// <summary>
    /// Enforces FAPI constraints on an authorization request.
    /// </summary>
    FapiEnforcementResult EnforceAuthorizeRequest(Client client, FapiAuthorizeContext context);

    /// <summary>
    /// Enforces FAPI constraints on a token request.
    /// </summary>
    FapiEnforcementResult EnforceTokenRequest(Client client, FapiTokenContext context);
}
