namespace Gatekeeper.Core.Constants;

/// <summary>
/// Status of a device code in the OAuth device flow.
/// </summary>
public enum DeviceCodeStatus
{
    /// <summary>Device code is pending user authorization.</summary>
    Pending,

    /// <summary>Device code has been authorized by user.</summary>
    Authorized,

    /// <summary>Device code authorization was denied by user.</summary>
    Denied,

    /// <summary>Device code has expired.</summary>
    Expired
}
