using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models.Dtos;

namespace Gatekeeper.Infrastructure.Federation;

/// <summary>
/// Claim mapper for Microsoft Entra ID (Azure AD) OIDC provider.
/// Maps Microsoft's id_token claims to Gatekeeper's internal user model.
/// </summary>
public sealed class MicrosoftMapper : IClaimMapper
{
    public string ProviderName => "microsoft";

    public MappedClaims MapClaims(IDictionary<string, object> rawClaims)
    {
        // Microsoft Entra ID claims: sub, oid, email, preferred_username, name, given_name, family_name, tid
        // Use 'oid' if available (more stable), fallback to 'sub'
        string subject = ExtractString(rawClaims, "oid")
            ?? ExtractString(rawClaims, "sub")
            ?? string.Empty;

        string? email = ExtractString(rawClaims, "email")
            ?? ExtractString(rawClaims, "preferred_username");

        string? name = ExtractString(rawClaims, "name");

        var additional = new Dictionary<string, object>();

        if (rawClaims.TryGetValue("given_name", out object? givenName) && givenName is not null)
            additional["given_name"] = givenName;

        if (rawClaims.TryGetValue("family_name", out object? familyName) && familyName is not null)
            additional["family_name"] = familyName;

        if (rawClaims.TryGetValue("tid", out object? tenantId) && tenantId is not null)
            additional["microsoft_tenant_id"] = tenantId;

        if (rawClaims.TryGetValue("preferred_username", out object? upn) && upn is not null)
            additional["preferred_username"] = upn;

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
