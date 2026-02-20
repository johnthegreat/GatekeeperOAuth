namespace Gatekeeper.Core.Models.Dtos;

/// <summary>
/// User login request.
/// </summary>
public sealed record LoginRequest(
    string Username,
    string Password
);
