namespace Gatekeeper.Core.Models;

/// <summary>
/// Health status of a deployment region.
/// </summary>
public sealed class RegionHealth
{
    /// <summary>Region identifier.</summary>
    public string Region { get; set; } = string.Empty;

    /// <summary>Whether the region is healthy.</summary>
    public bool IsHealthy { get; set; }

    /// <summary>Latency in milliseconds to the region.</summary>
    public int LatencyMs { get; set; }

    /// <summary>Last health check time.</summary>
    public DateTimeOffset LastCheckedAt { get; set; } = DateTimeOffset.UtcNow;

    /// <summary>Number of consecutive failures.</summary>
    public int ConsecutiveFailures { get; set; }

    /// <summary>Status message.</summary>
    public string? StatusMessage { get; set; }
}
