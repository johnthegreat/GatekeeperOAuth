using Gatekeeper.Core.Constants;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Admin API for monitoring usage of deprecated OAuth grant types.
/// Helps with migration planning from legacy grants to OAuth 2.1 compliant flows.
/// </summary>
[ApiController]
[Route("api/v1/admin/deprecated-grants")]
public sealed class AdminDeprecatedGrantsController : ControllerBase
{
    private readonly GatekeeperDbContext _db;
    private readonly ILogger<AdminDeprecatedGrantsController> _logger;

    public AdminDeprecatedGrantsController(
        GatekeeperDbContext db,
        ILogger<AdminDeprecatedGrantsController> logger)
    {
        _db = db;
        _logger = logger;
    }

    /// <summary>
    /// Gets statistics on deprecated grant type usage.
    /// Helps identify which clients need migration to OAuth 2.1 compliant flows.
    /// </summary>
    /// <param name="days">Number of days to look back (default: 30).</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>Deprecated grant usage statistics.</returns>
    [HttpGet("stats")]
    [ProducesResponseType(typeof(DeprecatedGrantStatsResponse), StatusCodes.Status200OK)]
    public async Task<IActionResult> GetDeprecatedGrantStats(
        [FromQuery] int days = 30,
        CancellationToken ct = default)
    {
        DateTimeOffset cutoff = DateTimeOffset.UtcNow.AddDays(-days);

        // Query audit events for deprecated grant usage
        var deprecatedGrantEvents = await _db.AuditEvents
            .Where(e => e.EventType == EventType.TokenIssued && e.CreatedAt >= cutoff)
            .ToListAsync(ct);

        // Parse metadata to find deprecated grants
        var implicitGrants = new List<DeprecatedGrantUsage>();
        var ropcGrants = new List<DeprecatedGrantUsage>();

        foreach (var evt in deprecatedGrantEvents)
        {
            if (string.IsNullOrEmpty(evt.Details))
                continue;

            try
            {
                var metadata = System.Text.Json.JsonSerializer.Deserialize<Dictionary<string, object>>(evt.Details);
                if (metadata is null)
                    continue;

                // Check if this is a deprecated grant
                if (!metadata.ContainsKey("deprecated_grant") || metadata["deprecated_grant"].ToString() != "True")
                    continue;

                if (!metadata.TryGetValue("grant_type", out var grantTypeObj))
                    continue;

                string? grantType = grantTypeObj?.ToString();
                string? clientId = metadata.TryGetValue("client_id", out var clientIdObj)
                    ? clientIdObj?.ToString()
                    : null;

                var usage = new DeprecatedGrantUsage(
                    evt.CreatedAt,
                    clientId ?? "unknown",
                    evt.ActorId ?? "unknown",
                    grantType ?? "unknown"
                );

                if (grantType == "implicit")
                {
                    implicitGrants.Add(usage);
                }
                else if (grantType == "password")
                {
                    ropcGrants.Add(usage);
                }
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Failed to parse audit event metadata for event {EventId}", evt.Id);
            }
        }

        // Calculate per-client stats
        var implicitByClient = implicitGrants
            .GroupBy(g => g.ClientId)
            .Select(g => new ClientGrantUsage(g.Key, g.Count(), g.Max(x => x.Timestamp)))
            .OrderByDescending(c => c.Count)
            .ToList();

        var ropcByClient = ropcGrants
            .GroupBy(g => g.ClientId)
            .Select(g => new ClientGrantUsage(g.Key, g.Count(), g.Max(x => x.Timestamp)))
            .OrderByDescending(c => c.Count)
            .ToList();

        var response = new DeprecatedGrantStatsResponse(
            days,
            cutoff,
            implicitGrants.Count,
            ropcGrants.Count,
            implicitByClient,
            ropcByClient,
            GenerateMigrationRecommendations(implicitByClient, ropcByClient)
        );

        return Ok(response);
    }

    /// <summary>
    /// Gets migration guide for moving from deprecated grants to OAuth 2.1 compliant flows.
    /// </summary>
    /// <returns>Migration guide documentation.</returns>
    [HttpGet("migration-guide")]
    [ProducesResponseType(typeof(MigrationGuideResponse), StatusCodes.Status200OK)]
    public IActionResult GetMigrationGuide()
    {
        var guide = new MigrationGuideResponse(
            "OAuth 2.1 Migration Guide",
            "Migrate from deprecated grant types to secure, modern OAuth 2.1 flows",
            new[]
            {
                new MigrationPath(
                    "Implicit Grant",
                    "Authorization Code + PKCE",
                    "high",
                    "The implicit grant flow has known security vulnerabilities:\n" +
                    "- Tokens exposed in URL fragments (browser history, logs)\n" +
                    "- No client authentication\n" +
                    "- No refresh tokens\n" +
                    "- Susceptible to token injection attacks",
                    new[]
                    {
                        "1. Update client configuration: Change allowed_grant_types from 'implicit' to 'authorization_code'",
                        "2. Implement PKCE in your client: Generate code_verifier and code_challenge",
                        "3. Update authorization request: Add code_challenge and code_challenge_method=S256",
                        "4. Exchange code for tokens: POST to /connect/token with authorization_code grant",
                        "5. Handle tokens securely: Store access/refresh tokens in httpOnly cookies or secure storage",
                        "6. Test the flow: Verify token issuance and refresh work correctly",
                        "7. Deploy and monitor: Roll out to users and monitor for issues"
                    },
                    "https://oauth.net/2.1/"
                ),
                new MigrationPath(
                    "Resource Owner Password Credentials (ROPC)",
                    "Authorization Code + PKCE",
                    "critical",
                    "The ROPC grant exposes user credentials to the client:\n" +
                    "- User passwords sent to client application\n" +
                    "- Phishing risk if client is compromised\n" +
                    "- No consent flow\n" +
                    "- Incompatible with MFA and federated identity",
                    new[]
                    {
                        "1. Assess client type: Determine if this is a first-party or third-party client",
                        "2. For first-party web/mobile apps: Migrate to authorization_code + PKCE flow",
                        "3. For native/mobile apps: Use system browser with PKCE (not embedded webview)",
                        "4. Update client configuration: Change allowed_grant_types from 'password' to 'authorization_code'",
                        "5. Remove password collection: Replace login form with redirect to authorization endpoint",
                        "6. Implement PKCE: Generate and verify code_challenge as per RFC 7636",
                        "7. Handle redirects: Register custom URI scheme (mobile) or http://localhost (desktop)",
                        "8. Test thoroughly: Verify MFA, federated login, and consent flows work",
                        "9. Communicate with users: Inform them of the more secure login flow",
                        "10. Deprecate old endpoint: Set sunset timeline and monitor usage"
                    },
                    "https://oauth.net/2.1/"
                )
            }
        );

        return Ok(guide);
    }

    private static string GenerateMigrationRecommendations(
        List<ClientGrantUsage> implicitClients,
        List<ClientGrantUsage> ropcClients)
    {
        if (implicitClients.Count == 0 && ropcClients.Count == 0)
        {
            return "✅ No deprecated grant usage detected. All clients are using OAuth 2.1 compliant flows.";
        }

        var recommendations = new List<string>();

        if (implicitClients.Count > 0)
        {
            recommendations.Add($"⚠️  IMPLICIT GRANT: {implicitClients.Count} client(s) using deprecated implicit flow");
            recommendations.Add($"   Priority clients to migrate: {string.Join(", ", implicitClients.Take(5).Select(c => c.ClientId))}");
        }

        if (ropcClients.Count > 0)
        {
            recommendations.Add($"🚨 ROPC GRANT: {ropcClients.Count} client(s) using deprecated password flow");
            recommendations.Add($"   Priority clients to migrate: {string.Join(", ", ropcClients.Take(5).Select(c => c.ClientId))}");
        }

        recommendations.Add("");
        recommendations.Add("📋 Recommended Actions:");
        recommendations.Add("1. Review migration guide: GET /api/v1/admin/deprecated-grants/migration-guide");
        recommendations.Add("2. Contact client owners to plan migration timeline");
        recommendations.Add("3. Set sunset date for deprecated grants (recommend 90 days)");
        recommendations.Add("4. Enable OAuth 2.1 enforcement: Set DisableImplicitGrant=true and DisableResourceOwnerPasswordCredentials=true");

        return string.Join("\n", recommendations);
    }
}

/// <summary>
/// Statistics on deprecated grant type usage.
/// </summary>
/// <param name="DaysAnalyzed">Number of days analyzed.</param>
/// <param name="SinceDate">Start date of analysis period.</param>
/// <param name="ImplicitGrantCount">Total implicit grant uses.</param>
/// <param name="RopcGrantCount">Total ROPC grant uses.</param>
/// <param name="ImplicitClientStats">Per-client implicit grant usage.</param>
/// <param name="RopcClientStats">Per-client ROPC grant usage.</param>
/// <param name="Recommendations">Migration recommendations.</param>
public sealed record DeprecatedGrantStatsResponse(
    int DaysAnalyzed,
    DateTimeOffset SinceDate,
    int ImplicitGrantCount,
    int RopcGrantCount,
    List<ClientGrantUsage> ImplicitClientStats,
    List<ClientGrantUsage> RopcClientStats,
    string Recommendations
);

/// <summary>
/// Usage statistics for a specific client.
/// </summary>
/// <param name="ClientId">The client ID.</param>
/// <param name="Count">Number of times the deprecated grant was used.</param>
/// <param name="LastUsed">Timestamp of most recent use.</param>
public sealed record ClientGrantUsage(
    string ClientId,
    int Count,
    DateTimeOffset LastUsed
);

/// <summary>
/// Individual deprecated grant usage event.
/// </summary>
/// <param name="Timestamp">When the grant was used.</param>
/// <param name="ClientId">Client that used the grant.</param>
/// <param name="UserId">User who authenticated.</param>
/// <param name="GrantType">Type of deprecated grant.</param>
public sealed record DeprecatedGrantUsage(
    DateTimeOffset Timestamp,
    string ClientId,
    string UserId,
    string GrantType
);

/// <summary>
/// Migration guide for deprecated grants.
/// </summary>
/// <param name="Title">Guide title.</param>
/// <param name="Summary">Guide summary.</param>
/// <param name="MigrationPaths">Available migration paths.</param>
public sealed record MigrationGuideResponse(
    string Title,
    string Summary,
    MigrationPath[] MigrationPaths
);

/// <summary>
/// Migration path from deprecated grant to modern flow.
/// </summary>
/// <param name="From">Deprecated grant type.</param>
/// <param name="To">Recommended modern flow.</param>
/// <param name="Priority">Migration priority (high/critical).</param>
/// <param name="SecurityConcerns">Security issues with deprecated grant.</param>
/// <param name="Steps">Step-by-step migration instructions.</param>
/// <param name="Reference">Reference documentation URL.</param>
public sealed record MigrationPath(
    string From,
    string To,
    string Priority,
    string SecurityConcerns,
    string[] Steps,
    string Reference
);
