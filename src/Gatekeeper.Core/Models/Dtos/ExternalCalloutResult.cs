namespace Gatekeeper.Core.Models.Dtos;

/// <summary>
/// Result of executing an external HTTP callout.
/// </summary>
public sealed record ExternalCalloutResult(
    bool Success,
    int? HttpStatusCode,
    string? ResponseBody,
    string? ErrorMessage,
    TimeSpan Duration
);
