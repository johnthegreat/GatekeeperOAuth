using System.CommandLine;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Gatekeeper.Cli.Commands;

/// <summary>
/// CLI commands for inspecting Gatekeeper server configuration and discovery documents.
/// </summary>
public static class ConfigCommand
{
    private static readonly JsonSerializerOptions PrettyPrint = new() { WriteIndented = true };

    /// <summary>
    /// Creates the <c>config</c> subcommand group with the <c>show</c> sub-command.
    /// </summary>
    /// <returns>A configured <see cref="Command"/> instance.</returns>
    public static Command Create()
    {
        var command = new Command("config")
        {
            Description = "Inspect server configuration and discovery documents"
        };

        command.Subcommands.Add(BuildShowCommand());

        return command;
    }

    // -------------------------------------------------------------------------
    // config show
    // -------------------------------------------------------------------------

    private static Command BuildShowCommand()
    {
        var serverOption = new Option<string>("--server")
        {
            Description = "Gatekeeper server URL",
            DefaultValueFactory = _ => "http://localhost:5000"
        };

        var cmd = new Command("show")
        {
            Description = "Fetch and display the OpenID Connect discovery document"
        };
        cmd.Options.Add(serverOption);

        cmd.SetAction(async (ParseResult parseResult, CancellationToken ct) =>
        {
            string server = parseResult.GetValue(serverOption)!;
            using HttpClient client = CliHttpClient.Create(server);
            try
            {
                HttpResponseMessage response =
                    await client.GetAsync("/.well-known/openid-configuration", ct);

                if (response.IsSuccessStatusCode)
                {
                    string json = await response.Content.ReadAsStringAsync(ct);
                    JsonNode? node = JsonNode.Parse(json);
                    Console.WriteLine(node?.ToJsonString(PrettyPrint) ?? json);
                }
                else
                {
                    string body = await response.Content.ReadAsStringAsync(ct);
                    Console.Error.WriteLine(
                        $"Error {(int)response.StatusCode} {response.StatusCode}: {body}");
                    Environment.ExitCode = 1;
                }
            }
            catch (HttpRequestException ex)
            {
                Console.Error.WriteLine($"Failed to connect to {server}: {ex.Message}");
                Environment.ExitCode = 1;
            }
        });

        return cmd;
    }
}
