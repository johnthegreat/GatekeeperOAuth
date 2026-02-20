namespace Gatekeeper.Core.Constants;

/// <summary>
/// Identifies the origin identity platform from which data is being migrated into Gatekeeper.
/// Each source type has a corresponding <c>IMigrationImporter</c> implementation that understands
/// its export format.
/// </summary>
public enum MigrationSourceType
{
    /// <summary>
    /// Keycloak identity server export (realm JSON format).
    /// Supports users, clients, roles, and identity providers.
    /// </summary>
    Keycloak,

    /// <summary>
    /// Auth0 tenant export (users, applications, connections).
    /// Supports users, clients, roles, and social connections.
    /// </summary>
    Auth0,

    /// <summary>
    /// Amazon Cognito User Pool export.
    /// Supports users, app clients, and groups.
    /// </summary>
    Cognito,

    /// <summary>
    /// Custom or proprietary identity system export.
    /// Uses a generic, Gatekeeper-defined import schema.
    /// </summary>
    Custom
}
