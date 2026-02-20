using System.Text.Json;

namespace Gatekeeper.Server.Tests;

/// <summary>
/// Shared JSON serializer options for test HTTP calls.
/// Matches the server's global SnakeCaseLower naming policy configured in Program.cs.
/// </summary>
internal static class TestJsonOptions
{
    internal static readonly JsonSerializerOptions SnakeCase = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower
    };
}
