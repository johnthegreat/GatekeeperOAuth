using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models.Dtos;

namespace Gatekeeper.Infrastructure.Federation;

/// <summary>
/// Claim mapper for GitHub OAuth provider.
/// Note: GitHub uses OAuth 2.0 (not OIDC), so data comes from /user endpoint.
/// </summary>
public sealed class GitHubMapper : IClaimMapper
{
    public string ProviderName => "github";

    public MappedClaims MapClaims(IDictionary<string, object> rawClaims)
    {
        // GitHub /user API response: id, login, email, name, avatar_url, bio, company, location
        string subject = ExtractString(rawClaims, "id") ?? string.Empty;
        string? login = ExtractString(rawClaims, "login");
        string? email = ExtractString(rawClaims, "email");

        // If email is null, use login@github.local as fallback
        if (string.IsNullOrEmpty(email) && !string.IsNullOrEmpty(login))
        {
            email = $"{login}@github.local";
        }

        string? name = ExtractString(rawClaims, "name")
            ?? login
            ?? "GitHub User";

        var additional = new Dictionary<string, object>();

        if (rawClaims.TryGetValue("login", out object? loginVal) && loginVal is not null)
            additional["github_login"] = loginVal;

        if (rawClaims.TryGetValue("avatar_url", out object? avatarUrl) && avatarUrl is not null)
            additional["picture"] = avatarUrl;

        if (rawClaims.TryGetValue("company", out object? company) && company is not null)
            additional["github_company"] = company;

        if (rawClaims.TryGetValue("location", out object? location) && location is not null)
            additional["github_location"] = location;

        if (rawClaims.TryGetValue("bio", out object? bio) && bio is not null)
            additional["github_bio"] = bio;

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
