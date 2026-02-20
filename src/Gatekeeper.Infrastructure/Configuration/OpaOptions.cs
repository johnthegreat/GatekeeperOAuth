namespace Gatekeeper.Infrastructure.Configuration;

/// <summary>
/// Configuration options for the Open Policy Agent (OPA) integration.
/// Bound from the <c>GATEKEEPER:Opa</c> configuration section.
/// </summary>
public sealed class OpaOptions
{
    /// <summary>Configuration section name for binding.</summary>
    public const string SectionName = "GATEKEEPER:Opa";

    /// <summary>
    /// The OPA server HTTP endpoint (e.g., "http://localhost:8181").
    /// </summary>
    public string Endpoint { get; set; } = "http://localhost:8181";

    /// <summary>
    /// The default Rego policy path used when no explicit path is provided
    /// (e.g., "authz/allow"). This maps to <c>/v1/data/{DefaultPolicyPath}</c>.
    /// </summary>
    public string DefaultPolicyPath { get; set; } = "authz/allow";

    /// <summary>
    /// Timeout for individual OPA HTTP requests.
    /// </summary>
    public TimeSpan Timeout { get; set; } = TimeSpan.FromSeconds(5);
}
