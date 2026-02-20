namespace Gatekeeper.Core.Models.Dtos;

/// <summary>
/// Encapsulates the attestation options to return to the client for WebAuthn registration,
/// plus an opaque session token to be stored server-side (Redis/DB) and passed back on completion.
/// </summary>
/// <param name="SessionId">Opaque server-side session key used to correlate begin→complete.</param>
/// <param name="OptionsJson">JSON-serialized <c>PublicKeyCredentialCreationOptions</c> to send to the browser.</param>
public record WebAuthnRegistrationOptions(string SessionId, string OptionsJson);
