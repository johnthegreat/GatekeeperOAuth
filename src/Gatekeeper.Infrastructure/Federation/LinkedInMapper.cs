using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models.Dtos;

namespace Gatekeeper.Infrastructure.Federation;

/// <summary>
/// Claim mapper for LinkedIn OAuth 2.0 / OIDC provider.
/// Maps LinkedIn API v2 claims to Gatekeeper's internal user model.
///
/// Required LinkedIn OAuth scopes: openid, profile, email, w_member_social
///
/// LinkedIn API v2 fields (from /v2/userinfo or /v2/me endpoint):
///   sub              — unique member identifier (OIDC)
///   localizedFirstName / firstName — given name
///   localizedLastName / lastName   — family name
///   emailAddress / email           — primary email address
///   profilePicture                 — profile image URL
///   vanityName                     — custom profile URL slug (preferred_username)
/// </summary>
public sealed class LinkedInMapper : IClaimMapper
{
    /// <inheritdoc />
    public string ProviderName => "linkedin";

    /// <inheritdoc />
    public MappedClaims MapClaims(IDictionary<string, object> rawClaims)
    {
        // LinkedIn OIDC userinfo endpoint returns "sub"; legacy v2 /me uses numeric ID.
        string subject = ExtractString(rawClaims, "sub") ?? string.Empty;

        // Given name: OIDC "given_name", v2 "localizedFirstName", fallback "firstName"
        string? givenName = ExtractString(rawClaims, "given_name")
            ?? ExtractString(rawClaims, "localizedFirstName")
            ?? ExtractString(rawClaims, "firstName");

        // Family name: OIDC "family_name", v2 "localizedLastName", fallback "lastName"
        string? familyName = ExtractString(rawClaims, "family_name")
            ?? ExtractString(rawClaims, "localizedLastName")
            ?? ExtractString(rawClaims, "lastName");

        // Composite display name
        string? name = ExtractString(rawClaims, "name");
        if (string.IsNullOrEmpty(name) && (!string.IsNullOrEmpty(givenName) || !string.IsNullOrEmpty(familyName)))
        {
            name = string.Join(" ", new[] { givenName, familyName }
                .Where(s => !string.IsNullOrEmpty(s)));
        }

        // Email: OIDC "email", legacy v2 "emailAddress"
        string? email = ExtractString(rawClaims, "email")
            ?? ExtractString(rawClaims, "emailAddress");

        var additional = new Dictionary<string, object>();

        if (!string.IsNullOrEmpty(givenName))
            additional["given_name"] = givenName;

        if (!string.IsNullOrEmpty(familyName))
            additional["family_name"] = familyName;

        // Profile picture: OIDC "picture", v2 nested object URL stored as "profilePicture"
        string? picture = ExtractString(rawClaims, "picture")
            ?? ExtractString(rawClaims, "profilePicture");
        if (!string.IsNullOrEmpty(picture))
            additional["picture"] = picture;

        // vanityName maps to preferred_username (the public profile slug)
        string? vanityName = ExtractString(rawClaims, "vanityName");
        if (!string.IsNullOrEmpty(vanityName))
            additional["preferred_username"] = vanityName;

        // Carry forward email_verified if present
        if (rawClaims.TryGetValue("email_verified", out object? verified) && verified is not null)
            additional["email_verified"] = verified;

        // Carry forward locale if present
        if (rawClaims.TryGetValue("locale", out object? locale) && locale is not null)
            additional["locale"] = locale;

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
