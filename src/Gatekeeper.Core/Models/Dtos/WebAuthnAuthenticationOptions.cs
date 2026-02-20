namespace Gatekeeper.Core.Models.Dtos;

/// <summary>
/// Encapsulates the assertion options to return to the client for WebAuthn authentication,
/// plus an opaque session token to be stored server-side (Redis/DB) and passed back on completion.
/// </summary>
/// <param name="SessionId">Opaque server-side session key used to correlate begin→complete.</param>
/// <param name="OptionsJson">JSON-serialized <c>PublicKeyCredentialRequestOptions</c> to send to the browser.</param>
public record WebAuthnAuthenticationOptions(string SessionId, string OptionsJson);
