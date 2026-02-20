using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;

namespace Gatekeeper.Infrastructure.Security;

/// <summary>
/// Enforces FAPI 1.0 Baseline profile constraints:
/// - PKCE with S256 only (plain rejected)
/// - No implicit flow (response_type=token rejected)
/// - State parameter required
/// - Nonce required for ID token requests
/// </summary>
public sealed class Fapi1BaselineEnforcer : IFapiProfileEnforcer
{
    /// <inheritdoc />
    public FapiProfile Profile => FapiProfile.Baseline;

    /// <inheritdoc />
    public FapiEnforcementResult EnforceAuthorizeRequest(Client client, FapiAuthorizeContext context)
    {
        // FAPI 1.0 Baseline §5.2.2-1: Only response_type=code allowed
        if (context.ResponseType is not null &&
            !string.Equals(context.ResponseType, "code", StringComparison.OrdinalIgnoreCase))
        {
            return FapiEnforcementResult.Fail(
                "invalid_request",
                "FAPI 1.0 Baseline: Only response_type=code is permitted. Implicit flow is not allowed.");
        }

        // FAPI 1.0 Baseline §5.2.2-2: PKCE required with S256 only
        if (string.IsNullOrWhiteSpace(context.CodeChallenge))
        {
            return FapiEnforcementResult.Fail(
                "invalid_request",
                "FAPI 1.0 Baseline: PKCE code_challenge is required.");
        }

        if (!string.IsNullOrWhiteSpace(context.CodeChallengeMethod) &&
            !string.Equals(context.CodeChallengeMethod, "S256", StringComparison.OrdinalIgnoreCase))
        {
            return FapiEnforcementResult.Fail(
                "invalid_request",
                "FAPI 1.0 Baseline: Only code_challenge_method=S256 is permitted.");
        }

        // FAPI 1.0 Baseline §5.2.2-3: State parameter required (for s_hash binding)
        if (string.IsNullOrWhiteSpace(context.State))
        {
            return FapiEnforcementResult.Fail(
                "invalid_request",
                "FAPI 1.0 Baseline: The state parameter is required for s_hash binding.");
        }

        // FAPI 1.0 Baseline §5.2.2-4: Nonce required for ID token integrity
        if (string.IsNullOrWhiteSpace(context.Nonce))
        {
            return FapiEnforcementResult.Fail(
                "invalid_request",
                "FAPI 1.0 Baseline: The nonce parameter is required.");
        }

        return FapiEnforcementResult.Success();
    }

    /// <inheritdoc />
    public FapiEnforcementResult EnforceTokenRequest(Client client, FapiTokenContext context)
    {
        // FAPI 1.0 Baseline has no additional token endpoint restrictions
        // beyond standard OAuth (client auth is already enforced by the framework)
        return FapiEnforcementResult.Success();
    }
}
