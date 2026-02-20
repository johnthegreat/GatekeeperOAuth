namespace Gatekeeper.Server.Configuration;

/// <summary>
/// Configuration options for the GraphQL API endpoint.
/// </summary>
public sealed class GraphQLOptions
{
    /// <summary>Whether to enable the Banana Cake Pop GraphQL IDE at /graphql/ui.</summary>
    public bool EnablePlayground { get; set; } = true;

    /// <summary>Whether to allow GraphQL introspection queries. Disable in production.</summary>
    public bool AllowIntrospection { get; set; } = true;

    /// <summary>Maximum query depth allowed (0 = unlimited).</summary>
    public int MaxQueryDepth { get; set; } = 10;

    /// <summary>Whether to enable Automatic Persisted Queries (APQ).</summary>
    public bool EnablePersistedQueries { get; set; } = true;

    /// <summary>Whether to restrict queries to an allowlist only.</summary>
    public bool QueryAllowlistOnly { get; set; }
}
