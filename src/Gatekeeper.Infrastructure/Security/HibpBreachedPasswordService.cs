using System.Security.Cryptography;
using System.Text;
using Gatekeeper.Core.Interfaces;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Security;

/// <summary>
/// Implements breached password detection using Have I Been Pwned (HIBP) Pwned Passwords API.
/// Uses k-anonymity model to protect privacy by only sending first 5 characters of SHA-1 hash.
/// </summary>
public sealed class HibpBreachedPasswordService : IBreachedPasswordService
{
    private const string HibpApiEndpoint = "https://api.pwnedpasswords.com/range/";
    private readonly HttpClient _httpClient;
    private readonly ILogger<HibpBreachedPasswordService> _logger;

    public HibpBreachedPasswordService(
        HttpClient httpClient,
        ILogger<HibpBreachedPasswordService> logger)
    {
        _httpClient = httpClient;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<bool> IsPasswordBreachedAsync(string password, CancellationToken ct)
    {
        int breachCount = await GetBreachCountAsync(password, ct);
        return breachCount > 0;
    }

    /// <inheritdoc />
    public async Task<int> GetBreachCountAsync(string password, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(password))
            return 0;

        try
        {
            // Step 1: Hash the password with SHA-1
            byte[] passwordBytes = Encoding.UTF8.GetBytes(password);
            byte[] hashBytes = SHA1.HashData(passwordBytes);
            string fullHash = Convert.ToHexString(hashBytes);

            // Step 2: Take first 5 characters (prefix) and remainder (suffix)
            string prefix = fullHash[..5];
            string suffix = fullHash[5..];

            // Step 3: Query HIBP API with prefix only (k-anonymity)
            string url = $"{HibpApiEndpoint}{prefix}";
            HttpResponseMessage response = await _httpClient.GetAsync(url, ct);

            if (!response.IsSuccessStatusCode)
            {
                _logger.LogWarning("HIBP API returned status {StatusCode}, failing open", response.StatusCode);
                return 0; // Fail-open for availability
            }

            // Step 4: Parse response (format: "{suffix}:{count}\r\n...")
            string responseBody = await response.Content.ReadAsStringAsync(ct);
            string[] lines = responseBody.Split('\n', StringSplitOptions.RemoveEmptyEntries);

            // Step 5: Find our suffix in the list
            foreach (string line in lines)
            {
                string[] parts = line.Split(':', 2);
                if (parts.Length != 2)
                    continue;

                string hashSuffix = parts[0].Trim();
                if (hashSuffix.Equals(suffix, StringComparison.OrdinalIgnoreCase))
                {
                    if (int.TryParse(parts[1].Trim(), out int count))
                    {
                        _logger.LogInformation("Password found in {Count} breaches", count);
                        return count;
                    }
                }
            }

            // Not found in breaches
            return 0;
        }
        catch (HttpRequestException ex)
        {
            _logger.LogWarning(ex, "HIBP API request failed, failing open");
            return 0; // Fail-open for availability
        }
        catch (TaskCanceledException ex)
        {
            _logger.LogWarning(ex, "HIBP API request timed out, failing open");
            return 0; // Fail-open for availability
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Unexpected error checking breached password, failing open");
            return 0; // Fail-open for availability
        }
    }
}
