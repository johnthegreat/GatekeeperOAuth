using System.DirectoryServices.Protocols;
using System.Net;
using System.Text;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// Manages LDAP connections including pooling, TLS/StartTLS negotiation,
/// bind operations, and paged directory searches using <see cref="System.DirectoryServices.Protocols"/>.
/// </summary>
public sealed class LdapConnectionManager : ILdapConnectionManager
{
    /// <summary>Default timeout for LDAP operations in seconds.</summary>
    private const int DefaultTimeoutSeconds = 30;

    /// <summary>Default page size for paged result searches.</summary>
    private const int DefaultPageSize = 500;

    /// <summary>LDAP matching rule OID for recursive group membership in Active Directory.</summary>
    private const string LdapMatchingRuleInChain = "1.2.840.113556.1.4.1941";

    /// <summary>
    /// Standard LDAP attributes to retrieve when searching for user entries.
    /// Includes both OpenLDAP and Active Directory common attributes.
    /// </summary>
    private static readonly string[] UserAttributes =
    [
        "dn", "uid", "sAMAccountName", "mail", "displayName",
        "cn", "sn", "givenName", "memberOf",
        "userAccountControl", "distinguishedName",
        "objectClass", "userPrincipalName"
    ];

    private readonly IKeyEncryptionService _keyEncryptionService;
    private readonly ILogger<LdapConnectionManager> _logger;

    /// <summary>
    /// Initializes a new instance of the <see cref="LdapConnectionManager"/> class.
    /// </summary>
    /// <param name="keyEncryptionService">Service for decrypting bind credentials stored with AES-256-GCM.</param>
    /// <param name="logger">Structured logger.</param>
    public LdapConnectionManager(
        IKeyEncryptionService keyEncryptionService,
        ILogger<LdapConnectionManager> logger)
    {
        _keyEncryptionService = keyEncryptionService;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<LdapConnectionTestResult> TestConnectionAsync(
        LdapConnectionConfig config, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(config);

        try
        {
            using LdapConnection connection = CreateConnection(config);
            PerformServiceAccountBind(connection, config);

            // Detect server type by reading the rootDSE
            string? serverType = DetectServerType(connection);

            // Validate the base DN is reachable
            bool baseDnValid = ValidateBaseDn(connection, config.BaseDn);

            _logger.LogInformation(
                "LDAP connection test succeeded for {Host}:{Port}, server type: {ServerType}, base DN valid: {BaseDnValid}",
                config.Host, config.Port, serverType ?? "Unknown", baseDnValid);

            return new LdapConnectionTestResult
            {
                Success = true,
                Message = "Connection and bind successful.",
                ServerType = serverType,
                BaseDnValid = baseDnValid
            };
        }
        catch (LdapException ex)
        {
            _logger.LogWarning(
                ex,
                "LDAP connection test failed for {Host}:{Port}: {ErrorMessage}",
                config.Host, config.Port, ex.Message);

            return new LdapConnectionTestResult
            {
                Success = false,
                Message = $"LDAP error: {ex.Message}",
                ServerType = null,
                BaseDnValid = false
            };
        }
        catch (Exception ex)
        {
            _logger.LogWarning(
                ex,
                "LDAP connection test failed for {Host}:{Port}: {ErrorMessage}",
                config.Host, config.Port, ex.Message);

            return new LdapConnectionTestResult
            {
                Success = false,
                Message = $"Connection failed: {ex.Message}",
                ServerType = null,
                BaseDnValid = false
            };
        }
    }

    /// <inheritdoc />
    public Task<bool> BindAsync(
        LdapConnectionConfig config, string userDn, string password, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(config);
        ArgumentException.ThrowIfNullOrWhiteSpace(userDn);
        ArgumentNullException.ThrowIfNull(password);

        try
        {
            using LdapConnection connection = CreateConnection(config);

            // Bind as the specified user with their plaintext password
            connection.Credential = new NetworkCredential(userDn, password);
            connection.AuthType = AuthType.Basic;
            connection.Bind();

            _logger.LogDebug("LDAP user bind succeeded for DN {UserDn} on {Host}:{Port}",
                userDn, config.Host, config.Port);

            return Task.FromResult(true);
        }
        catch (LdapException ex)
        {
            _logger.LogDebug(
                ex,
                "LDAP user bind failed for DN {UserDn} on {Host}:{Port}: {ErrorMessage}",
                userDn, config.Host, config.Port, ex.Message);

            return Task.FromResult(false);
        }
    }

    /// <inheritdoc />
    public Task<LdapUserDto?> SearchUserAsync(
        LdapConnectionConfig config, string username, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(config);
        ArgumentException.ThrowIfNullOrWhiteSpace(username);

        using LdapConnection connection = CreateConnection(config);
        PerformServiceAccountBind(connection, config);

        string searchBase = config.UserSearchBase ?? config.BaseDn;
        string filter = string.Format(config.SearchFilter, EscapeLdapFilterValue(username));

        var searchRequest = new SearchRequest(
            searchBase,
            filter,
            SearchScope.Subtree,
            UserAttributes);

        searchRequest.TimeLimit = TimeSpan.FromSeconds(DefaultTimeoutSeconds);

        SearchResponse response = (SearchResponse)connection.SendRequest(searchRequest);

        if (response.Entries.Count == 0)
        {
            _logger.LogDebug("LDAP user search returned no results for username {Username}", username);
            return Task.FromResult<LdapUserDto?>(null);
        }

        SearchResultEntry entry = response.Entries[0];
        LdapUserDto user = MapEntryToDto(entry);

        _logger.LogDebug("LDAP user search found DN {Dn} for username {Username}",
            user.Dn, username);

        return Task.FromResult<LdapUserDto?>(user);
    }

    /// <inheritdoc />
    public Task<IReadOnlyList<LdapUserDto>> SearchUsersAsync(
        LdapConnectionConfig config, string filter, int maxResults, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(config);
        ArgumentException.ThrowIfNullOrWhiteSpace(filter);

        using LdapConnection connection = CreateConnection(config);
        PerformServiceAccountBind(connection, config);

        string searchBase = config.UserSearchBase ?? config.BaseDn;
        var results = new List<LdapUserDto>();

        // Use paged results control for large result sets
        var pageControl = new PageResultRequestControl(DefaultPageSize);
        var searchRequest = new SearchRequest(
            searchBase,
            filter,
            SearchScope.Subtree,
            UserAttributes)
        {
            TimeLimit = TimeSpan.FromSeconds(DefaultTimeoutSeconds)
        };
        searchRequest.Controls.Add(pageControl);

        while (true)
        {
            SearchResponse response = (SearchResponse)connection.SendRequest(searchRequest);

            foreach (SearchResultEntry entry in response.Entries)
            {
                results.Add(MapEntryToDto(entry));

                if (results.Count >= maxResults)
                {
                    _logger.LogDebug(
                        "LDAP paged search reached max results limit of {MaxResults}",
                        maxResults);
                    return Task.FromResult<IReadOnlyList<LdapUserDto>>(results);
                }
            }

            // Check for the paged results response control to determine if more pages exist
            PageResultResponseControl? responseControl = null;
            foreach (DirectoryControl control in response.Controls)
            {
                if (control is PageResultResponseControl pagedResponse)
                {
                    responseControl = pagedResponse;
                    break;
                }
            }

            if (responseControl is null || responseControl.Cookie.Length == 0)
            {
                break;
            }

            // Set the cookie for the next page
            pageControl.Cookie = responseControl.Cookie;
        }

        _logger.LogDebug("LDAP search returned {Count} users for filter {Filter}",
            results.Count, filter);

        return Task.FromResult<IReadOnlyList<LdapUserDto>>(results);
    }

    /// <inheritdoc />
    public Task<IReadOnlyList<string>> GetGroupMembershipsAsync(
        LdapConnectionConfig config, string userDn, bool resolveNested, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(config);
        ArgumentException.ThrowIfNullOrWhiteSpace(userDn);

        using LdapConnection connection = CreateConnection(config);
        PerformServiceAccountBind(connection, config);

        string searchBase = config.GroupSearchBase ?? config.BaseDn;
        var groups = new List<string>();

        if (resolveNested)
        {
            // Use Active Directory recursive membership filter via matching rule OID
            string filter = $"(member:{LdapMatchingRuleInChain}:={EscapeLdapFilterValue(userDn)})";
            var searchRequest = new SearchRequest(
                searchBase,
                filter,
                SearchScope.Subtree,
                ["distinguishedName"]);

            searchRequest.TimeLimit = TimeSpan.FromSeconds(DefaultTimeoutSeconds);
            SearchResponse response = (SearchResponse)connection.SendRequest(searchRequest);

            foreach (SearchResultEntry entry in response.Entries)
            {
                groups.Add(entry.DistinguishedName);
            }
        }
        else
        {
            // Read the memberOf attribute directly from the user entry
            var searchRequest = new SearchRequest(
                userDn,
                "(objectClass=*)",
                SearchScope.Base,
                ["memberOf"]);

            searchRequest.TimeLimit = TimeSpan.FromSeconds(DefaultTimeoutSeconds);
            SearchResponse response = (SearchResponse)connection.SendRequest(searchRequest);

            if (response.Entries.Count > 0)
            {
                SearchResultEntry entry = response.Entries[0];
                DirectoryAttribute? memberOfAttr = GetAttribute(entry, "memberOf");

                if (memberOfAttr is not null)
                {
                    for (int i = 0; i < memberOfAttr.Count; i++)
                    {
                        string? value = memberOfAttr[i]?.ToString();
                        if (!string.IsNullOrEmpty(value))
                        {
                            groups.Add(value);
                        }
                    }
                }
            }
        }

        _logger.LogDebug(
            "LDAP group membership query for {UserDn} returned {Count} groups (nested: {Nested})",
            userDn, groups.Count, resolveNested);

        return Task.FromResult<IReadOnlyList<string>>(groups);
    }

    // ── Connection factory ──────────────────────────────────────────────

    /// <summary>
    /// Creates and configures an <see cref="LdapConnection"/> with the appropriate
    /// TLS settings, protocol version, and timeouts.
    /// </summary>
    private LdapConnection CreateConnection(LdapConnectionConfig config)
    {
        var directoryId = new LdapDirectoryIdentifier(config.Host, config.Port);
        var connection = new LdapConnection(directoryId)
        {
            AuthType = AuthType.Basic,
            AutoBind = false
        };

        connection.SessionOptions.ProtocolVersion = 3;
        connection.Timeout = TimeSpan.FromSeconds(DefaultTimeoutSeconds);

        if (config.UseTls)
        {
            connection.SessionOptions.SecureSocketLayer = true;
        }

        if (config.UseStartTls)
        {
            connection.SessionOptions.StartTransportLayerSecurity(null);
        }

        return connection;
    }

    /// <summary>
    /// Performs a bind using the service account credentials from the configuration.
    /// For anonymous bind, when no <see cref="LdapConnectionConfig.BindDn"/> is set,
    /// an anonymous bind is performed.
    /// </summary>
    private void PerformServiceAccountBind(LdapConnection connection, LdapConnectionConfig config)
    {
        if (string.IsNullOrEmpty(config.BindDn))
        {
            // Anonymous bind
            connection.AuthType = AuthType.Anonymous;
            connection.Bind();
            return;
        }

        string password = DecryptBindPassword(config);
        connection.Credential = new NetworkCredential(config.BindDn, password);
        connection.AuthType = AuthType.Basic;
        connection.Bind();
    }

    /// <summary>
    /// Decrypts the AES-256-GCM encrypted bind credential from the configuration.
    /// </summary>
    private string DecryptBindPassword(LdapConnectionConfig config)
    {
        if (string.IsNullOrEmpty(config.BindCredentialEncrypted))
        {
            return string.Empty;
        }

        byte[] decryptedBytes = _keyEncryptionService.Decrypt(config.BindCredentialEncrypted);
        return Encoding.UTF8.GetString(decryptedBytes);
    }

    // ── Server type detection ───────────────────────────────────────────

    /// <summary>
    /// Detects the LDAP server type by reading the rootDSE entry.
    /// Returns "ActiveDirectory" if the rootDSE contains the AD-specific
    /// <c>isGlobalCatalogReady</c> attribute, "OpenLDAP" if it contains
    /// <c>objectClass: OpenLDAProotDSE</c>, or "Unknown" otherwise.
    /// </summary>
    private static string? DetectServerType(LdapConnection connection)
    {
        try
        {
            var rootDseRequest = new SearchRequest(
                string.Empty,
                "(objectClass=*)",
                SearchScope.Base,
                ["*", "+"]);

            rootDseRequest.TimeLimit = TimeSpan.FromSeconds(10);
            SearchResponse rootDseResponse = (SearchResponse)connection.SendRequest(rootDseRequest);

            if (rootDseResponse.Entries.Count == 0)
            {
                return null;
            }

            SearchResultEntry rootDse = rootDseResponse.Entries[0];

            // Active Directory detection
            if (GetAttribute(rootDse, "isGlobalCatalogReady") is not null
                || GetAttribute(rootDse, "forestFunctionality") is not null)
            {
                return "ActiveDirectory";
            }

            // OpenLDAP detection
            DirectoryAttribute? objectClassAttr = GetAttribute(rootDse, "objectClass");
            if (objectClassAttr is not null)
            {
                for (int i = 0; i < objectClassAttr.Count; i++)
                {
                    if (string.Equals(objectClassAttr[i]?.ToString(),
                        "OpenLDAProotDSE", StringComparison.OrdinalIgnoreCase))
                    {
                        return "OpenLDAP";
                    }
                }
            }

            return "Unknown";
        }
        catch
        {
            return null;
        }
    }

    // ── Base DN validation ──────────────────────────────────────────────

    /// <summary>
    /// Validates that the configured base DN exists and is reachable by performing
    /// a base-scoped search on it.
    /// </summary>
    private static bool ValidateBaseDn(LdapConnection connection, string baseDn)
    {
        try
        {
            var request = new SearchRequest(
                baseDn,
                "(objectClass=*)",
                SearchScope.Base,
                ["dn"]);

            request.TimeLimit = TimeSpan.FromSeconds(10);
            SearchResponse response = (SearchResponse)connection.SendRequest(request);

            return response.Entries.Count > 0;
        }
        catch
        {
            return false;
        }
    }

    // ── Entry mapping ───────────────────────────────────────────────────

    /// <summary>
    /// Maps a <see cref="SearchResultEntry"/> to an <see cref="LdapUserDto"/>,
    /// extracting standard user attributes and all raw attribute values.
    /// </summary>
    private static LdapUserDto MapEntryToDto(SearchResultEntry entry)
    {
        var attributes = new Dictionary<string, List<string>>();

        foreach (DirectoryAttribute attr in entry.Attributes.Values)
        {
            var values = new List<string>();
            for (int i = 0; i < attr.Count; i++)
            {
                object? rawValue = attr[i];
                if (rawValue is byte[] bytes)
                {
                    values.Add(Convert.ToBase64String(bytes));
                }
                else
                {
                    string? strValue = rawValue?.ToString();
                    if (strValue is not null)
                    {
                        values.Add(strValue);
                    }
                }
            }

            attributes[attr.Name] = values;
        }

        // Extract username: prefer sAMAccountName, fall back to uid
        string? username = GetFirstValue(entry, "sAMAccountName")
            ?? GetFirstValue(entry, "uid");

        // Extract email
        string? email = GetFirstValue(entry, "mail");

        // Extract display name: prefer displayName, fall back to cn
        string? displayName = GetFirstValue(entry, "displayName")
            ?? GetFirstValue(entry, "cn");

        // Extract group memberships from memberOf attribute
        var groups = new List<string>();
        DirectoryAttribute? memberOfAttr = GetAttribute(entry, "memberOf");
        if (memberOfAttr is not null)
        {
            for (int i = 0; i < memberOfAttr.Count; i++)
            {
                string? value = memberOfAttr[i]?.ToString();
                if (!string.IsNullOrEmpty(value))
                {
                    groups.Add(value);
                }
            }
        }

        return new LdapUserDto
        {
            Dn = entry.DistinguishedName,
            Username = username,
            Email = email,
            DisplayName = displayName,
            Groups = groups,
            Attributes = attributes
        };
    }

    // ── Attribute helpers ───────────────────────────────────────────────

    /// <summary>
    /// Gets a <see cref="DirectoryAttribute"/> from an entry by name, returning <c>null</c>
    /// if the attribute is not present.
    /// </summary>
    private static DirectoryAttribute? GetAttribute(SearchResultEntry entry, string attributeName)
    {
        if (entry.Attributes.Contains(attributeName))
        {
            return entry.Attributes[attributeName];
        }

        return null;
    }

    /// <summary>
    /// Gets the first string value of an attribute from an entry, or <c>null</c>
    /// if the attribute is not present or has no values.
    /// </summary>
    private static string? GetFirstValue(SearchResultEntry entry, string attributeName)
    {
        DirectoryAttribute? attr = GetAttribute(entry, attributeName);
        if (attr is not null && attr.Count > 0)
        {
            return attr[0]?.ToString();
        }

        return null;
    }

    // ── LDAP filter escaping ────────────────────────────────────────────

    /// <summary>
    /// Escapes special characters in an LDAP filter value per RFC 4515 to prevent
    /// LDAP injection attacks. Characters escaped: <c>\ * ( ) NUL</c>.
    /// </summary>
    private static string EscapeLdapFilterValue(string value)
    {
        var sb = new StringBuilder(value.Length + 10);

        foreach (char c in value)
        {
            switch (c)
            {
                case '\\':
                    sb.Append("\\5c");
                    break;
                case '*':
                    sb.Append("\\2a");
                    break;
                case '(':
                    sb.Append("\\28");
                    break;
                case ')':
                    sb.Append("\\29");
                    break;
                case '\0':
                    sb.Append("\\00");
                    break;
                default:
                    sb.Append(c);
                    break;
            }
        }

        return sb.ToString();
    }
}
