namespace Gatekeeper.Infrastructure.Configuration;

/// <summary>
/// Configuration for service mesh integration and context-aware access.
/// Bound from GATEKEEPER:ServiceMesh configuration section.
/// </summary>
public sealed class ServiceMeshOptions
{
    /// <summary>Configuration section name.</summary>
    public const string SectionName = "GATEKEEPER:ServiceMesh";

    /// <summary>Whether service mesh integration is enabled.</summary>
    public bool Enabled { get; set; }

    /// <summary>gRPC listen port for Istio ext_authz (default 9090).</summary>
    public int GrpcPort { get; set; } = 9090;

    /// <summary>Default policy action when no matching policy is found (Allow or Deny).</summary>
    public string DefaultAction { get; set; } = "Deny";

    /// <summary>Cache duration in seconds for policy evaluations (default 30).</summary>
    public int PolicyCacheSeconds { get; set; } = 30;
}
