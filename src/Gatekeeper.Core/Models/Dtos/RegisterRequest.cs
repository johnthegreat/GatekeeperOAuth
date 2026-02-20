namespace Gatekeeper.Core.Models.Dtos;

/// <summary>
/// User registration request.
/// </summary>
public sealed record RegisterRequest(
    string Username,
    string Email,
    string Password,
    string? DisplayName = null
);
