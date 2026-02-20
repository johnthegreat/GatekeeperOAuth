namespace Gatekeeper.Cli;

/// <summary>
/// Shared HTTP client factory for CLI commands.
/// </summary>
public static class CliHttpClient
{
    /// <summary>
    /// Creates a configured <see cref="HttpClient"/> pointing at the given server URL.
    /// Optionally adds the admin API key header.
    /// </summary>
    /// <param name="serverUrl">Base URL of the Gatekeeper server.</param>
    /// <param name="apiKey">Optional admin API key sent via <c>X-Api-Key</c> header.</param>
    /// <returns>A new <see cref="HttpClient"/> instance.</returns>
    public static HttpClient Create(string serverUrl, string? apiKey = null)
    {
        var client = new HttpClient { BaseAddress = new Uri(serverUrl) };
        if (!string.IsNullOrEmpty(apiKey))
        {
            client.DefaultRequestHeaders.Add("X-Api-Key", apiKey);
        }
        return client;
    }
}
