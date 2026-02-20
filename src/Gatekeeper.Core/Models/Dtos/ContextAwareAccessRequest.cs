namespace Gatekeeper.Core.Models.Dtos;

/// <summary>
/// Request for context-aware access evaluation combining multiple signals.
/// Used by both the REST API and gRPC Istio ext_authz adapter.
/// </summary>
/// <param name="SubjectToken">Bearer token identifying the user/service.</param>
/// <param name="TargetService">The service or resource being accessed.</param>
/// <param name="SourceIp">Client IP address.</param>
/// <param name="DeviceId">Optional device identifier for device trust lookup.</param>
/// <param name="UserAgent">Optional user agent string.</param>
/// <param name="HttpMethod">HTTP method of the original request.</param>
/// <param name="RequestPath">Path of the original request.</param>
/// <param name="Headers">Optional additional headers from the original request.</param>
public sealed record ContextAwareAccessRequest(
    string? SubjectToken,
    string TargetService,
    string? SourceIp = null,
    string? DeviceId = null,
    string? UserAgent = null,
    string? HttpMethod = null,
    string? RequestPath = null,
    IReadOnlyDictionary<string, string>? Headers = null
);
