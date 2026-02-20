using System.Text.Json;

namespace Gatekeeper.Infrastructure.TokenEngine;

/// <summary>
/// Builds additional JWT claims for DPoP-bound tokens (RFC 9449 §6.1).
/// </summary>
internal static class DPoPClaimsHelper
{
    /// <summary>
    /// Returns a claims dictionary containing the <c>cnf</c> claim with the JWK thumbprint
    /// when a DPoP JKT is present; otherwise returns <c>null</c>.
    /// </summary>
    /// <param name="dpopJkt">The JWK thumbprint from a validated DPoP proof, or <c>null</c>.</param>
    public static IReadOnlyDictionary<string, object>? BuildCnfClaims(string? dpopJkt)
    {
        if (dpopJkt is null)
            return null;

        // Pass the cnf claim as a JsonElement so that Microsoft.IdentityModel
        // serializes it as a nested JSON object in the JWT payload:
        //   "cnf": { "jkt": "<thumbprint>" }
        // Using a raw string → JsonDocument → JsonElement ensures correct serialization.
        string cnfJson = JsonSerializer.Serialize(new { jkt = dpopJkt });
        JsonElement cnfElement = JsonDocument.Parse(cnfJson).RootElement.Clone();

        return new Dictionary<string, object>
        {
            ["cnf"] = cnfElement
        };
    }
}
