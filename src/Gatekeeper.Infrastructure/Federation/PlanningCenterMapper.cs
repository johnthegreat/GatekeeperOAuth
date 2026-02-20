using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models.Dtos;

namespace Gatekeeper.Infrastructure.Federation;

/// <summary>
/// Claim mapper for Planning Center Online.
/// Maps PCO-specific id_token claims to Gatekeeper's internal format.
///
/// PCO id_token claims:
///   sub             — numeric string user identifier
///   name            — single display name field (no given/family split)
///   email           — user email address
///   organization_id — integer, the PCO organization
///   organization_name — string, human-readable organization name
/// </summary>
public sealed class PlanningCenterMapper : IClaimMapper
{
    public string ProviderName => "planning_center";

    /// <inheritdoc />
    public MappedClaims MapClaims(IDictionary<string, object> rawClaims)
    {
        string subject = ExtractString(rawClaims, "sub") ?? string.Empty;
        string? email = ExtractString(rawClaims, "email");
        string? name = ExtractString(rawClaims, "name");

        var additional = new Dictionary<string, object>();

        // Organization claims are custom to Planning Center — carry them forward
        // for downstream tenant mapping and authorization decisions.
        if (rawClaims.TryGetValue("organization_id", out object? orgId) && orgId is not null)
            additional["organization_id"] = orgId;

        if (rawClaims.TryGetValue("organization_name", out object? orgName) && orgName is not null)
            additional["organization_name"] = orgName;

        return new MappedClaims(
            Subject: subject,
            Email: email,
            Name: name,
            AdditionalClaims: additional.Count > 0 ? additional : null);
    }

    private static string? ExtractString(IDictionary<string, object> claims, string key)
    {
        return claims.TryGetValue(key, out object? value) ? value?.ToString() : null;
    }
}
