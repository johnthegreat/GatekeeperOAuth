namespace Gatekeeper.Core.Models.Dtos;

/// <summary>
/// Password reset initiation request.
/// </summary>
public sealed record PasswordResetRequest(string Email);

/// <summary>
/// Password reset completion request.
/// </summary>
public sealed record PasswordResetCompletion(string Token, string NewPassword);
