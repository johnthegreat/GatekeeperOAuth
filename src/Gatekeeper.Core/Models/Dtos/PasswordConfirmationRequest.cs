namespace Gatekeeper.Core.Models.Dtos;

/// <summary>
/// Request to confirm user password for sensitive operations.
/// </summary>
public sealed record PasswordConfirmationRequest(string Password);
