using System.Text.Json.Serialization;

namespace Gatekeeper.Core.Models.Dtos;

/// <summary>
/// Options controlling the behaviour of a migration import operation.
/// </summary>
public sealed record MigrationOptions
{
    /// <summary>The name of the source platform (e.g., "keycloak", "auth0", "cognito", "custom").</summary>
    public string SourceType { get; init; } = string.Empty;

    /// <summary>
    /// When <see langword="true"/> the import runs in validation-only mode and no data is persisted.
    /// Defaults to <see langword="true"/> to prevent accidental writes.
    /// </summary>
    public bool DryRun { get; init; } = true;

    /// <summary>
    /// Strategy used when an entity already exists in the target tenant.
    /// Accepted values: <c>skip</c>, <c>overwrite</c>, <c>newest_wins</c>, <c>merge_properties</c>.
    /// Defaults to <c>skip</c>.
    /// </summary>
    public string ConflictResolution { get; init; } = "skip";

    /// <summary>Number of entities processed per database transaction. Defaults to 100.</summary>
    public int BatchSize { get; init; } = 100;

    /// <summary>Whether to import user accounts from the source data. Defaults to <see langword="true"/>.</summary>
    public bool ImportUsers { get; init; } = true;

    /// <summary>Whether to import OAuth clients/applications from the source data. Defaults to <see langword="true"/>.</summary>
    public bool ImportClients { get; init; } = true;

    /// <summary>Whether to import roles and their assignments from the source data. Defaults to <see langword="true"/>.</summary>
    public bool ImportRoles { get; init; } = true;

    /// <summary>Whether to import identity provider configurations from the source data. Defaults to <see langword="true"/>.</summary>
    public bool ImportIdentityProviders { get; init; } = true;
}

/// <summary>
/// Summary of a completed or dry-run migration import operation, including counts and diagnostic messages.
/// </summary>
public sealed record MigrationReport
{
    /// <summary>The name of the source platform that was imported from.</summary>
    public string SourceType { get; init; } = string.Empty;

    /// <summary>UTC timestamp when the import operation was started.</summary>
    public DateTimeOffset StartedAt { get; init; }

    /// <summary>UTC timestamp when the import operation finished. <see langword="null"/> if still in progress.</summary>
    public DateTimeOffset? CompletedAt { get; init; }

    /// <summary>
    /// <see langword="true"/> when no data was persisted; the report describes what would have happened
    /// in a live run.
    /// </summary>
    public bool DryRun { get; init; }

    /// <summary>Number of user accounts successfully imported.</summary>
    public int UsersImported { get; init; }

    /// <summary>Number of user accounts skipped due to conflict resolution rules or filters.</summary>
    public int UsersSkipped { get; init; }

    /// <summary>Number of user accounts that could not be imported due to errors.</summary>
    public int UsersErrored { get; init; }

    /// <summary>Number of OAuth clients successfully imported.</summary>
    public int ClientsImported { get; init; }

    /// <summary>Number of OAuth clients skipped due to conflict resolution rules or filters.</summary>
    public int ClientsSkipped { get; init; }

    /// <summary>Number of OAuth clients that could not be imported due to errors.</summary>
    public int ClientsErrored { get; init; }

    /// <summary>Number of roles successfully imported.</summary>
    public int RolesImported { get; init; }

    /// <summary>Number of roles skipped due to conflict resolution rules or filters.</summary>
    public int RolesSkipped { get; init; }

    /// <summary>Number of identity provider configurations successfully imported.</summary>
    public int IdentityProvidersImported { get; init; }

    /// <summary>Non-fatal diagnostic messages raised during the import, such as data normalisation notes.</summary>
    public List<string> Warnings { get; init; } = [];

    /// <summary>Error messages for entities that could not be imported.</summary>
    public List<string> Errors { get; init; } = [];
}

/// <summary>
/// Represents a single user account extracted from a source identity platform, normalised into
/// Gatekeeper's import schema.
/// </summary>
public sealed record MigrationUserDto
{
    /// <summary>Identifier of the user in the source system. May be <see langword="null"/> for custom sources.</summary>
    public string? ExternalId { get; init; }

    /// <summary>The unique login name for the user. Required.</summary>
    public string Username { get; init; } = string.Empty;

    /// <summary>Primary email address of the user. May be <see langword="null"/> if the source does not provide one.</summary>
    public string? Email { get; init; }

    /// <summary>Human-readable display name for the user. May be <see langword="null"/>.</summary>
    public string? DisplayName { get; init; }

    /// <summary>
    /// Pre-hashed password exported from the source system.
    /// <see langword="null"/> when the source does not export password hashes (e.g., Auth0).
    /// </summary>
    public string? PasswordHash { get; init; }

    /// <summary>
    /// Algorithm identifier for <see cref="PasswordHash"/> (e.g., <c>bcrypt</c>, <c>argon2id</c>).
    /// <see langword="null"/> when <see cref="PasswordHash"/> is absent.
    /// </summary>
    public string? PasswordHashAlgorithm { get; init; }

    /// <summary>Role names assigned to this user in the source system.</summary>
    public List<string> Roles { get; init; } = [];

    /// <summary>Group names the user belongs to in the source system.</summary>
    public List<string> Groups { get; init; } = [];

    /// <summary>
    /// Arbitrary key-value attributes from the source system (e.g., custom claims, metadata).
    /// May be <see langword="null"/> when no additional attributes are present.
    /// </summary>
    public Dictionary<string, string>? Attributes { get; init; }

    /// <summary>Whether the user account should be active after import.</summary>
    public bool IsActive { get; init; }

    /// <summary>Whether the user had multi-factor authentication enabled in the source system.</summary>
    public bool MfaEnabled { get; init; }
}

/// <summary>
/// Represents an OAuth 2.0 client (application) extracted from a source identity platform,
/// normalised into Gatekeeper's import schema.
/// </summary>
public sealed record MigrationClientDto
{
    /// <summary>The OAuth client identifier. Must be unique within the target tenant.</summary>
    public string ClientId { get; init; } = string.Empty;

    /// <summary>Human-readable name for the client. May be <see langword="null"/>.</summary>
    public string? ClientName { get; init; }

    /// <summary>
    /// Plaintext client secret for confidential clients.
    /// <see langword="null"/> for public clients.
    /// Will be hashed with Argon2id before persistence.
    /// </summary>
    public string? ClientSecret { get; init; }

    /// <summary>Allowed redirect URIs for this client.</summary>
    public List<string> RedirectUris { get; init; } = [];

    /// <summary>OAuth grant types the client is permitted to use (e.g., <c>authorization_code</c>, <c>client_credentials</c>).</summary>
    public List<string> GrantTypes { get; init; } = [];

    /// <summary>OAuth scopes the client is allowed to request.</summary>
    public List<string> Scopes { get; init; } = [];

    /// <summary>
    /// <see langword="true"/> for confidential clients that authenticate with a secret;
    /// <see langword="false"/> for public clients (SPAs, native apps).
    /// </summary>
    public bool IsConfidential { get; init; }

    /// <summary>Whether the client should be active after import.</summary>
    public bool IsActive { get; init; }
}
