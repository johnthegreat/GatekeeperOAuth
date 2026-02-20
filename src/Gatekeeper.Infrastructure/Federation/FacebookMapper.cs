using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models.Dtos;

namespace Gatekeeper.Infrastructure.Federation;

/// <summary>
/// Claim mapper for Facebook Graph API OAuth 2.0 provider.
/// Maps Facebook Graph API fields to Gatekeeper's internal user model.
///
/// Required Facebook OAuth scopes: public_profile, email
///
/// Facebook Graph API /me fields (requested via ?fields=id,first_name,last_name,email,name,picture):
///   id         — unique Facebook user identifier → sub
///   first_name → given_name
///   last_name  → family_name
///   email      → email (requires email permission)
///   name       → name (full display name)
///   picture    — nested object: { data: { url: "...", ... } } → picture
/// </summary>
public sealed class FacebookMapper : IClaimMapper
{
    /// <inheritdoc />
    public string ProviderName => "facebook";

    /// <inheritdoc />
    public MappedClaims MapClaims(IDictionary<string, object> rawClaims)
    {
        // Facebook primary identifier is "id" (numeric string)
        string subject = ExtractString(rawClaims, "id") ?? string.Empty;

        string? givenName = ExtractString(rawClaims, "first_name");
        string? familyName = ExtractString(rawClaims, "last_name");

        // "name" is the full display name Facebook provides
        string? name = ExtractString(rawClaims, "name");
        if (string.IsNullOrEmpty(name) && (!string.IsNullOrEmpty(givenName) || !string.IsNullOrEmpty(familyName)))
        {
            name = string.Join(" ", new[] { givenName, familyName }
                .Where(s => !string.IsNullOrEmpty(s)));
        }

        string? email = ExtractString(rawClaims, "email");

        var additional = new Dictionary<string, object>();

        if (!string.IsNullOrEmpty(givenName))
            additional["given_name"] = givenName;

        if (!string.IsNullOrEmpty(familyName))
            additional["family_name"] = familyName;

        // Facebook returns picture as a nested object: { "data": { "url": "...", "is_silhouette": false } }
        // Adapters may pre-flatten this to "picture.data.url" or pass through the raw object.
        // We handle both: a pre-flattened string key and the raw nested-object pattern.
        string? pictureUrl = ExtractString(rawClaims, "picture.data.url")
            ?? ExtractPictureUrl(rawClaims);
        if (!string.IsNullOrEmpty(pictureUrl))
            additional["picture"] = pictureUrl;

        // Facebook link (profile URL) — carry forward as facebook_link
        string? link = ExtractString(rawClaims, "link");
        if (!string.IsNullOrEmpty(link))
            additional["facebook_link"] = link;

        // Locale may be returned in some Graph API responses
        if (rawClaims.TryGetValue("locale", out object? locale) && locale is not null)
            additional["locale"] = locale;

        return new MappedClaims(
            Subject: subject,
            Email: email,
            Name: name,
            AdditionalClaims: additional.Count > 0 ? additional : null);
    }

    /// <summary>
    /// Attempts to extract a picture URL from the nested Facebook "picture" object structure:
    /// { "data": { "url": "https://..." } }
    /// </summary>
    private static string? ExtractPictureUrl(IDictionary<string, object> claims)
    {
        if (!claims.TryGetValue("picture", out object? pictureValue) || pictureValue is null)
            return null;

        // If it's already a plain string, return it directly
        if (pictureValue is string pictureString)
            return string.IsNullOrEmpty(pictureString) ? null : pictureString;

        // If it's a nested dictionary (deserialized JSON object), drill into data.url
        if (pictureValue is IDictionary<string, object> pictureDict)
        {
            if (pictureDict.TryGetValue("data", out object? dataValue) &&
                dataValue is IDictionary<string, object> dataDict)
            {
                return dataDict.TryGetValue("url", out object? urlValue)
                    ? urlValue?.ToString()
                    : null;
            }
        }

        return null;
    }

    private static string? ExtractString(IDictionary<string, object> claims, string key)
    {
        return claims.TryGetValue(key, out object? value) ? value?.ToString() : null;
    }
}
