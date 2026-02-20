namespace Gatekeeper.Core.Models;

/// <summary>
/// Geographic regions for data residency enforcement.
/// </summary>
public enum DataResidencyRegion
{
    /// <summary>No region restriction.</summary>
    Global,

    /// <summary>European Union.</summary>
    EU,

    /// <summary>United States.</summary>
    US,

    /// <summary>Asia-Pacific.</summary>
    APAC,

    /// <summary>Canada.</summary>
    CA,

    /// <summary>United Kingdom.</summary>
    UK,

    /// <summary>Australia.</summary>
    AU
}
