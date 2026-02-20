using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models.Dtos;

namespace Gatekeeper.Infrastructure.Federation;

/// <summary>
/// Claim mapper for Apple Sign In OIDC provider (appleid.apple.com).
/// Maps Apple's id_token claims to Gatekeeper's internal user model.
/// </summary>
public sealed class AppleMapper : IClaimMapper
{
    public string ProviderName => "apple";

    public MappedClaims MapClaims(IDictionary<string, object> rawClaims)
    {
        // Apple id_token claims: sub, email, email_verified (string "true"/"false"), is_private_email
        string subject = ExtractString(rawClaims, "sub") ?? string.Empty;
        string? email = ExtractString(rawClaims, "email");

        // Apple doesn't provide name in id_token, use email prefix as fallback
        string? name = !string.IsNullOrEmpty(email)
            ? email.Split('@')[0]
            : "Apple User";

        var additional = new Dictionary<string, object>();

        // Apple returns email_verified as string "true"/"false", not boolean
        if (rawClaims.TryGetValue("email_verified", out object? verified) && verified is not null)
            additional["email_verified"] = verified;

        if (rawClaims.TryGetValue("is_private_email", out object? isPrivate) && isPrivate is not null)
            additional["apple_is_private_email"] = isPrivate;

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
