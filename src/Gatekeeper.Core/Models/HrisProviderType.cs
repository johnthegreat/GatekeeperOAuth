namespace Gatekeeper.Core.Models;

/// <summary>
/// Supported HRIS (Human Resource Information System) provider types.
/// </summary>
public enum HrisProviderType
{
    /// <summary>BambooHR REST API integration.</summary>
    BambooHr,
    /// <summary>Workday SOAP/REST API integration.</summary>
    Workday,
    /// <summary>Custom HRIS via webhook.</summary>
    Custom
}
