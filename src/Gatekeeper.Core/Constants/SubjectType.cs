namespace Gatekeeper.Core.Constants;

/// <summary>
/// OIDC subject identifier types (public or pairwise).
/// Pairwise subjects prevent client correlation by using different sub values per client.
/// </summary>
public enum SubjectType
{
    /// <summary>Public subject — sub claim is the user's ID (same across all clients).</summary>
    Public = 0,

    /// <summary>Pairwise subject — sub claim is derived from user ID + sector identifier (unique per client/sector).</summary>
    Pairwise = 1
}
