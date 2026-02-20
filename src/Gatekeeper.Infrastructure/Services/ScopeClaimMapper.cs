using System.Text.Json;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// Maps OIDC scopes to claims and resolves claim values for users.
/// Standard OIDC mappings + custom scope→claims from DB.
/// </summary>
public sealed class ScopeClaimMapper : IScopeClaimMapper
{
    private readonly GatekeeperDbContext _db;

    /// <summary>
    /// Standard OIDC scope-to-claim mappings.
    /// </summary>
    private static readonly Dictionary<string, string[]> StandardMappings = new()
    {
        ["openid"] = ["sub"],
        ["profile"] = ["name", "preferred_username"],
        ["email"] = ["email", "email_verified"]
    };

    public ScopeClaimMapper(GatekeeperDbContext db)
    {
        _db = db;
    }

    /// <inheritdoc />
    public async Task<IReadOnlySet<string>> GetClaimsForScopesAsync(
        IEnumerable<string> scopes, CancellationToken ct)
    {
        var claims = new HashSet<string>();

        var scopeList = scopes.ToList();

        // Add standard mappings
        foreach (string scope in scopeList)
        {
            if (StandardMappings.TryGetValue(scope, out string[]? standardClaims))
            {
                foreach (string claim in standardClaims)
                    claims.Add(claim);
            }
        }

        // Add custom mappings from DB
        List<Scope> dbScopes = await _db.Scopes
            .Where(s => scopeList.Contains(s.Name) && s.IsActive && s.Claims != null)
            .ToListAsync(ct);

        foreach (Scope dbScope in dbScopes)
        {
            if (string.IsNullOrEmpty(dbScope.Claims))
                continue;

            string[]? customClaims = JsonSerializer.Deserialize<string[]>(dbScope.Claims);
            if (customClaims is not null)
            {
                foreach (string claim in customClaims)
                    claims.Add(claim);
            }
        }

        return claims;
    }

    /// <inheritdoc />
    public async Task<IDictionary<string, object>> GetClaimValuesAsync(
        Guid userId, IEnumerable<string> scopes, CancellationToken ct)
    {
        IReadOnlySet<string> requestedClaims = await GetClaimsForScopesAsync(scopes, ct);

        User? user = await _db.Users.FindAsync([userId], ct);
        if (user is null)
            return new Dictionary<string, object>();

        var values = new Dictionary<string, object>();

        foreach (string claim in requestedClaims)
        {
            switch (claim)
            {
                case "sub":
                    values["sub"] = user.Id.ToString();
                    break;
                case "name":
                    if (user.DisplayName is not null)
                        values["name"] = user.DisplayName;
                    break;
                case "preferred_username":
                    values["preferred_username"] = user.Username;
                    break;
                case "email":
                    values["email"] = user.Email;
                    break;
                case "email_verified":
                    values["email_verified"] = user.EmailVerified;
                    break;
            }
        }

        return values;
    }
}
