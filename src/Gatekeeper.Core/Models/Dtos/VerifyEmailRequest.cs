namespace Gatekeeper.Core.Models.Dtos;

/// <summary>
/// Email verification request.
/// </summary>
public sealed record VerifyEmailRequest(string Token);
