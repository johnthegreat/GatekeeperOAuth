using System.Text.Json;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Federation;

/// <summary>
/// LDAP/Active Directory external identity provider adapter. Authenticates users
/// by performing an LDAP bind with their credentials and retrieves directory
/// attributes for claim mapping.
/// </summary>
public sealed class LdapExternalIdpAdapter : IExternalIdpAdapter
{
    /// <summary>
    /// Standard LDAP attribute-to-Gatekeeper claim mappings.
    /// </summary>
    private static readonly Dictionary<string, string> DefaultClaimMappings = new(StringComparer.OrdinalIgnoreCase)
    {
        ["sAMAccountName"] = "username",
        ["uid"] = "username",
        ["mail"] = "email",
        ["displayName"] = "name",
        ["cn"] = "name",
        ["givenName"] = "given_name",
        ["sn"] = "family_name",
        ["memberOf"] = "groups",
        ["userPrincipalName"] = "upn",
        ["distinguishedName"] = "dn",
        ["userAccountControl"] = "user_account_control"
    };

    private readonly ILdapConnectionManager _ldapConnectionManager;
    private readonly IEventPublisher _eventPublisher;
    private readonly ILogger<LdapExternalIdpAdapter> _logger;

    /// <inheritdoc />
    public string ProtocolType => "ldap";

    /// <summary>
    /// Initializes a new instance of the <see cref="LdapExternalIdpAdapter"/> class.
    /// </summary>
    /// <param name="ldapConnectionManager">LDAP connection manager for bind and search operations.</param>
    /// <param name="eventPublisher">Domain event publisher for audit trail.</param>
    /// <param name="logger">Structured logger.</param>
    public LdapExternalIdpAdapter(
        ILdapConnectionManager ldapConnectionManager,
        IEventPublisher eventPublisher,
        ILogger<LdapExternalIdpAdapter> logger)
    {
        _ldapConnectionManager = ldapConnectionManager;
        _eventPublisher = eventPublisher;
        _logger = logger;
    }

    /// <inheritdoc />
    /// <remarks>
    /// LDAP authentication does not use browser redirects. This method returns
    /// an empty string because LDAP uses direct bind authentication via
    /// <see cref="HandleCallbackAsync"/> with username/password parameters.
    /// </remarks>
    public Task<string> GetAuthorizationUrlAsync(
        IdentityProvider provider,
        string state,
        string redirectUri,
        CancellationToken ct)
    {
        // LDAP does not use OAuth-style redirects. Authentication is performed
        // directly via HandleCallbackAsync with username/password parameters.
        return Task.FromResult(string.Empty);
    }

    /// <inheritdoc />
    /// <remarks>
    /// For LDAP, the <paramref name="parameters"/> dictionary must contain
    /// <c>username</c> and <c>password</c> keys. The adapter will:
    /// <list type="number">
    ///   <item>Search for the user entry by username to resolve the full DN.</item>
    ///   <item>Attempt an LDAP bind with the resolved DN and supplied password.</item>
    ///   <item>On success, retrieve user attributes and map them to Gatekeeper claims.</item>
    /// </list>
    /// </remarks>
    public async Task<ExternalAuthResult> HandleCallbackAsync(
        IdentityProvider provider,
        IDictionary<string, string> parameters,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(provider);
        ArgumentNullException.ThrowIfNull(parameters);

        if (!parameters.TryGetValue("username", out string? username) || string.IsNullOrEmpty(username))
        {
            return new ExternalAuthResult(
                Success: false,
                Subject: string.Empty,
                Error: "Missing username parameter",
                ProviderName: provider.Name);
        }

        if (!parameters.TryGetValue("password", out string? password) || string.IsNullOrEmpty(password))
        {
            return new ExternalAuthResult(
                Success: false,
                Subject: string.Empty,
                Error: "Missing password parameter",
                ProviderName: provider.Name);
        }

        LdapConnectionConfig ldapConfig = ParseLdapConfig(provider);

        // Publish bind attempted event
        await PublishEventAsync(
            EventType.LdapBindAttempted,
            provider.TenantId,
            username,
            provider.Name,
            new Dictionary<string, object> { ["username"] = username },
            ct);

        // Step 1: Search for the user to resolve their DN
        LdapUserDto? userEntry;
        try
        {
            userEntry = await _ldapConnectionManager.SearchUserAsync(ldapConfig, username, ct);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(
                ex,
                "LDAP user search failed for username {Username} on provider {Provider}",
                username, provider.Name);

            await PublishEventAsync(
                EventType.LdapBindFailed,
                provider.TenantId,
                username,
                provider.Name,
                new Dictionary<string, object>
                {
                    ["username"] = username,
                    ["reason"] = "User search failed"
                },
                ct);

            return new ExternalAuthResult(
                Success: false,
                Subject: string.Empty,
                Error: "LDAP user search failed",
                ProviderName: provider.Name);
        }

        if (userEntry is null)
        {
            _logger.LogDebug(
                "LDAP user not found for username {Username} on provider {Provider}",
                username, provider.Name);

            await PublishEventAsync(
                EventType.LdapBindFailed,
                provider.TenantId,
                username,
                provider.Name,
                new Dictionary<string, object>
                {
                    ["username"] = username,
                    ["reason"] = "User not found"
                },
                ct);

            return new ExternalAuthResult(
                Success: false,
                Subject: string.Empty,
                Error: "User not found in directory",
                ProviderName: provider.Name);
        }

        // Step 2: Check if the account is disabled (Active Directory userAccountControl)
        if (IsAccountDisabled(userEntry))
        {
            _logger.LogWarning(
                "LDAP bind rejected: account disabled for DN {Dn} on provider {Provider}",
                userEntry.Dn, provider.Name);

            await PublishEventAsync(
                EventType.LdapBindFailed,
                provider.TenantId,
                username,
                provider.Name,
                new Dictionary<string, object>
                {
                    ["username"] = username,
                    ["dn"] = userEntry.Dn,
                    ["reason"] = "Account disabled"
                },
                ct);

            return new ExternalAuthResult(
                Success: false,
                Subject: string.Empty,
                Error: "Account is disabled",
                ProviderName: provider.Name);
        }

        // Step 3: Authenticate by binding as the user
        bool bindSuccess;
        try
        {
            bindSuccess = await _ldapConnectionManager.BindAsync(ldapConfig, userEntry.Dn, password, ct);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(
                ex,
                "LDAP bind operation threw exception for DN {Dn} on provider {Provider}",
                userEntry.Dn, provider.Name);

            await PublishEventAsync(
                EventType.LdapBindFailed,
                provider.TenantId,
                username,
                provider.Name,
                new Dictionary<string, object>
                {
                    ["username"] = username,
                    ["dn"] = userEntry.Dn,
                    ["reason"] = "Bind exception"
                },
                ct);

            return new ExternalAuthResult(
                Success: false,
                Subject: string.Empty,
                Error: "LDAP authentication failed",
                ProviderName: provider.Name);
        }

        if (!bindSuccess)
        {
            _logger.LogDebug(
                "LDAP bind failed for DN {Dn} on provider {Provider}",
                userEntry.Dn, provider.Name);

            await PublishEventAsync(
                EventType.LdapBindFailed,
                provider.TenantId,
                username,
                provider.Name,
                new Dictionary<string, object>
                {
                    ["username"] = username,
                    ["dn"] = userEntry.Dn,
                    ["reason"] = "Invalid credentials"
                },
                ct);

            return new ExternalAuthResult(
                Success: false,
                Subject: string.Empty,
                Error: "Invalid credentials",
                ProviderName: provider.Name);
        }

        // Step 4: Map LDAP attributes to Gatekeeper claims
        Dictionary<string, string> mappedClaims = MapAttributesToClaims(
            userEntry, ParseCustomMappings(provider));

        string subject = userEntry.Dn;
        string? email = userEntry.Email;
        string? displayName = userEntry.DisplayName;

        _logger.LogInformation(
            "LDAP bind succeeded for subject {Subject} via provider {Provider}",
            subject, provider.Name);

        await PublishEventAsync(
            EventType.LdapBindSucceeded,
            provider.TenantId,
            username,
            provider.Name,
            new Dictionary<string, object>
            {
                ["username"] = username,
                ["dn"] = userEntry.Dn,
                ["email"] = email ?? string.Empty,
                ["groups_count"] = userEntry.Groups.Count
            },
            ct);

        return new ExternalAuthResult(
            Success: true,
            Subject: subject,
            Email: email,
            DisplayName: displayName,
            Claims: mappedClaims,
            ProviderName: provider.Name);
    }

    // ── Configuration parsing ───────────────────────────────────────────

    /// <summary>
    /// Parses the <see cref="IdentityProvider.Configuration"/> JSON blob into
    /// an <see cref="LdapConnectionConfig"/>. Only populates the fields relevant
    /// for LDAP operations (host, port, TLS, bind DN, search filter, etc.).
    /// </summary>
    private static LdapConnectionConfig ParseLdapConfig(IdentityProvider provider)
    {
        if (string.IsNullOrEmpty(provider.Configuration))
        {
            throw new InvalidOperationException(
                $"Identity provider '{provider.Name}' has no configuration JSON.");
        }

        LdapConnectionConfig config = JsonSerializer.Deserialize<LdapConnectionConfig>(
            provider.Configuration,
            new JsonSerializerOptions { PropertyNameCaseInsensitive = true })
            ?? throw new InvalidOperationException(
                $"Failed to parse LDAP configuration for provider '{provider.Name}'.");

        config.TenantId = provider.TenantId;
        return config;
    }

    /// <summary>
    /// Parses custom claim mappings from the <see cref="IdentityProvider.ClaimMappings"/>
    /// JSON. Returns an empty dictionary if no custom mappings are configured.
    /// </summary>
    private static Dictionary<string, string> ParseCustomMappings(IdentityProvider provider)
    {
        if (string.IsNullOrEmpty(provider.ClaimMappings))
        {
            return [];
        }

        try
        {
            return JsonSerializer.Deserialize<Dictionary<string, string>>(
                provider.ClaimMappings,
                new JsonSerializerOptions { PropertyNameCaseInsensitive = true })
                ?? [];
        }
        catch
        {
            return [];
        }
    }

    // ── Claim mapping ───────────────────────────────────────────────────

    /// <summary>
    /// Maps LDAP user attributes to Gatekeeper claims. Custom mappings from
    /// the provider configuration take precedence over default mappings.
    /// </summary>
    private static Dictionary<string, string> MapAttributesToClaims(
        LdapUserDto user,
        Dictionary<string, string> customMappings)
    {
        var claims = new Dictionary<string, string>();

        // Merge default and custom mappings; custom takes precedence
        var effectiveMappings = new Dictionary<string, string>(DefaultClaimMappings, StringComparer.OrdinalIgnoreCase);
        foreach (KeyValuePair<string, string> kvp in customMappings)
        {
            effectiveMappings[kvp.Key] = kvp.Value;
        }

        // Apply mappings from raw LDAP attributes
        foreach (KeyValuePair<string, List<string>> attr in user.Attributes)
        {
            if (!effectiveMappings.TryGetValue(attr.Key, out string? claimType))
            {
                continue;
            }

            if (string.Equals(claimType, "groups", StringComparison.OrdinalIgnoreCase))
            {
                // Groups are multi-valued; join with semicolons
                claims[claimType] = string.Join(";", attr.Value);
            }
            else if (attr.Value.Count > 0)
            {
                claims[claimType] = attr.Value[0];
            }
        }

        // Ensure standard claims are populated from the DTO if not already set
        if (!claims.ContainsKey("username") && !string.IsNullOrEmpty(user.Username))
        {
            claims["username"] = user.Username;
        }

        if (!claims.ContainsKey("email") && !string.IsNullOrEmpty(user.Email))
        {
            claims["email"] = user.Email;
        }

        if (!claims.ContainsKey("name") && !string.IsNullOrEmpty(user.DisplayName))
        {
            claims["name"] = user.DisplayName;
        }

        if (user.Groups.Count > 0 && !claims.ContainsKey("groups"))
        {
            claims["groups"] = string.Join(";", user.Groups);
        }

        // Always include the DN as a claim
        claims["dn"] = user.Dn;

        return claims;
    }

    // ── Active Directory helpers ────────────────────────────────────────

    /// <summary>
    /// Checks if the user account is disabled based on the Active Directory
    /// <c>userAccountControl</c> attribute. Bit 0x0002 (ACCOUNTDISABLE) indicates
    /// the account is disabled.
    /// </summary>
    private static bool IsAccountDisabled(LdapUserDto user)
    {
        if (!user.Attributes.TryGetValue("userAccountControl", out List<string>? values)
            || values.Count == 0)
        {
            return false;
        }

        if (!int.TryParse(values[0], out int uac))
        {
            return false;
        }

        // ACCOUNTDISABLE flag = 0x0002
        const int AccountDisableFlag = 0x0002;
        return (uac & AccountDisableFlag) != 0;
    }

    // ── Event publishing ────────────────────────────────────────────────

    /// <summary>
    /// Publishes a domain event for LDAP operations.
    /// </summary>
    private async Task PublishEventAsync(
        EventType eventType,
        Guid tenantId,
        string actorId,
        string providerName,
        IDictionary<string, object>? data,
        CancellationToken ct)
    {
        var domainEvent = new DomainEvent(
            Id: Guid.NewGuid(),
            EventType: eventType,
            TenantId: tenantId,
            ActorType: ActorType.User,
            ActorId: actorId,
            TargetType: "IdentityProvider",
            TargetId: providerName,
            Timestamp: DateTimeOffset.UtcNow,
            CorrelationId: null,
            Data: data);

        await _eventPublisher.PublishAsync(domainEvent, ct);
    }
}
