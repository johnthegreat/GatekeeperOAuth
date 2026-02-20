using Gatekeeper.Core.Models.Dtos;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Orchestrates SAML 2.0 authentication flows, including AuthnRequest generation,
/// response processing, and single logout for both SP-initiated and IdP-initiated scenarios.
/// </summary>
public interface ISamlService
{
    /// <summary>
    /// Generates a base64-encoded SAML 2.0 AuthnRequest for the specified Identity Provider.
    /// The encoding and binding type (HTTP-POST or HTTP-Redirect) is determined by the
    /// IdP's configured <see cref="Gatekeeper.Core.Constants.SamlBinding"/>.
    /// </summary>
    /// <param name="identityProviderId">The unique identifier of the SAML IdP configuration to target.</param>
    /// <param name="relayState">Optional opaque relay state value to be round-tripped through the IdP.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>
    /// An encoded AuthnRequest string suitable for use in the appropriate SAML binding.
    /// For HTTP-Redirect binding, this is a deflated and base64-encoded XML document.
    /// For HTTP-POST binding, this is a base64-encoded XML document.
    /// </returns>
    Task<string> GenerateAuthnRequestAsync(Guid identityProviderId, string? relayState, CancellationToken ct);

    /// <summary>
    /// Processes a SAML 2.0 response received from an Identity Provider, validates the
    /// signature and assertion conditions, and returns the extracted assertion on success.
    /// </summary>
    /// <param name="samlResponse">
    /// The base64-encoded SAML response XML string as received from the IdP POST or redirect.
    /// </param>
    /// <param name="relayState">The relay state value returned by the IdP, used to correlate the request.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The validated <see cref="SamlAssertionDto"/> containing user identity and attributes.</returns>
    /// <exception cref="InvalidOperationException">
    /// Thrown when signature validation fails, the assertion is expired, or the audience does not match.
    /// </exception>
    Task<SamlAssertionDto> ProcessResponseAsync(string samlResponse, string? relayState, CancellationToken ct);

    /// <summary>
    /// Generates a base64-encoded SAML 2.0 LogoutRequest for the specified Identity Provider,
    /// used to initiate SP-initiated Single Logout.
    /// </summary>
    /// <param name="identityProviderId">The unique identifier of the SAML IdP configuration to target.</param>
    /// <param name="nameId">The NameID value of the user whose session is being terminated.</param>
    /// <param name="sessionIndex">The session index from the original assertion, if available.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>An encoded LogoutRequest string appropriate for the IdP's configured binding.</returns>
    Task<string> GenerateLogoutRequestAsync(Guid identityProviderId, string nameId, string? sessionIndex, CancellationToken ct);

    /// <summary>
    /// Processes a SAML 2.0 LogoutResponse received from an Identity Provider after a
    /// SP-initiated logout request, validating the response status and completing the SLO flow.
    /// </summary>
    /// <param name="samlResponse">The base64-encoded SAML LogoutResponse XML string from the IdP.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="InvalidOperationException">
    /// Thrown when the logout response indicates a failure or cannot be validated.
    /// </exception>
    Task ProcessLogoutResponseAsync(string samlResponse, CancellationToken ct);
}
