using System.Security.Cryptography;
using System.Text;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Models;

namespace Gatekeeper.Infrastructure.Security;

/// <summary>
/// Calculates pairwise subject identifiers for OIDC clients.
/// Pairwise subjects prevent client correlation by using different sub values per client/sector.
/// </summary>
public static class PairwiseSubjectCalculator
{
    /// <summary>
    /// Computes the subject identifier for a user based on client's SubjectType.
    /// For public subjects, returns the user's ID as-is.
    /// For pairwise subjects, returns HMAC-SHA256 hash of (userId + sectorIdentifier).
    /// </summary>
    /// <param name="userId">The user's globally unique ID.</param>
    /// <param name="client">The OAuth client requesting the subject.</param>
    /// <param name="salt">Server-side salt for pairwise subjects (should be consistent per deployment).</param>
    /// <returns>Subject identifier string.</returns>
    public static string ComputeSubject(Guid userId, Client client, string salt)
    {
        if (client.SubjectType == SubjectType.Public)
        {
            // Public subject — return user ID directly
            return userId.ToString();
        }

        // Pairwise subject — compute HMAC-SHA256(userId + sectorIdentifier, salt)
        string sectorIdentifier = client.SectorIdentifierUri ?? client.ClientId;
        string input = $"{userId}|{sectorIdentifier}";
        byte[] saltBytes = Encoding.UTF8.GetBytes(salt);
        byte[] inputBytes = Encoding.UTF8.GetBytes(input);

        using HMACSHA256 hmac = new HMACSHA256(saltBytes);
        byte[] hash = hmac.ComputeHash(inputBytes);

        // Return hex-encoded hash as the pairwise subject
        return Convert.ToHexString(hash).ToLowerInvariant();
    }
}
