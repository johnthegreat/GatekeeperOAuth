using System.CommandLine;

namespace Gatekeeper.Cli.Commands;

/// <summary>
/// CLI command for checking Gatekeeper server health.
/// </summary>
public static class HealthCommand
{
    /// <summary>
    /// Creates the <c>health</c> subcommand and wires up its handler.
    /// </summary>
    /// <returns>A configured <see cref="Command"/> instance.</returns>
    public static Command Create()
    {
        var serverOption = new Option<string>("--server")
        {
            Description = "Gatekeeper server URL",
            DefaultValueFactory = _ => "http://localhost:5000"
        };

        var command = new Command("health")
        {
            Description = "Check Gatekeeper server health"
        };
        command.Options.Add(serverOption);

        command.SetAction(async (ParseResult parseResult, CancellationToken ct) =>
        {
            string server = parseResult.GetValue(serverOption)!;
            using HttpClient client = CliHttpClient.Create(server);
            try
            {
                HttpResponseMessage response = await client.GetAsync("/health", ct);
                if (response.IsSuccessStatusCode)
                {
                    string body = await response.Content.ReadAsStringAsync(ct);
                    Console.WriteLine($"Server is healthy: {body}");
                }
                else
                {
                    Console.Error.WriteLine($"Server returned {(int)response.StatusCode} {response.StatusCode}");
                    Environment.ExitCode = 1;
                }
            }
            catch (HttpRequestException ex)
            {
                Console.Error.WriteLine($"Failed to connect to {server}: {ex.Message}");
                Environment.ExitCode = 1;
            }
        });

        return command;
    }
}
