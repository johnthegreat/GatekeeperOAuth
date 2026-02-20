using System.CommandLine;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Gatekeeper.Cli.Commands;

/// <summary>
/// CLI commands for managing users via the Gatekeeper Admin API.
/// </summary>
public static class UserCommand
{
    private static readonly JsonSerializerOptions PrettyPrint = new() { WriteIndented = true };

    /// <summary>
    /// Creates the <c>user</c> subcommand group with <c>list</c> and <c>search</c> sub-commands.
    /// </summary>
    /// <returns>A configured <see cref="Command"/> instance.</returns>
    public static Command Create()
    {
        var command = new Command("user") { Description = "Manage users" };

        command.Subcommands.Add(BuildListCommand());
        command.Subcommands.Add(BuildSearchCommand());

        return command;
    }

    // -------------------------------------------------------------------------
    // Shared options
    // -------------------------------------------------------------------------

    private static Option<string> BuildServerOption() =>
        new("--server")
        {
            Description = "Gatekeeper server URL",
            DefaultValueFactory = _ => "http://localhost:5000"
        };

    private static Option<string> BuildApiKeyOption() =>
        new("--api-key")
        {
            Description = "Admin API key (X-Api-Key header)",
            Required = true
        };

    // -------------------------------------------------------------------------
    // user list
    // -------------------------------------------------------------------------

    private static Command BuildListCommand()
    {
        var serverOption = BuildServerOption();
        var apiKeyOption = BuildApiKeyOption();

        var pageOption = new Option<int>("--page")
        {
            Description = "Page number (1-based)",
            DefaultValueFactory = _ => 1
        };

        var pageSizeOption = new Option<int>("--page-size")
        {
            Description = "Number of results per page",
            DefaultValueFactory = _ => 20
        };

        var cmd = new Command("list") { Description = "List registered users" };
        cmd.Options.Add(serverOption);
        cmd.Options.Add(apiKeyOption);
        cmd.Options.Add(pageOption);
        cmd.Options.Add(pageSizeOption);

        cmd.SetAction(async (ParseResult parseResult, CancellationToken ct) =>
        {
            string server = parseResult.GetValue(serverOption)!;
            string apiKey = parseResult.GetValue(apiKeyOption)!;
            int page = parseResult.GetValue(pageOption);
            int pageSize = parseResult.GetValue(pageSizeOption);

            using HttpClient client = CliHttpClient.Create(server, apiKey);
            try
            {
                string url = $"/api/v1/users?page={page}&pageSize={pageSize}";
                HttpResponseMessage response = await client.GetAsync(url, ct);

                if (response.IsSuccessStatusCode)
                {
                    string json = await response.Content.ReadAsStringAsync(ct);
                    JsonNode? node = JsonNode.Parse(json);
                    Console.WriteLine(node?.ToJsonString(PrettyPrint) ?? json);
                }
                else
                {
                    await PrintError(response, ct);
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

    // -------------------------------------------------------------------------
    // user search
    // -------------------------------------------------------------------------

    private static Command BuildSearchCommand()
    {
        var serverOption = BuildServerOption();
        var apiKeyOption = BuildApiKeyOption();

        var emailOption = new Option<string>("--email")
        {
            Description = "Email address to search for",
            Required = true
        };

        var cmd = new Command("search") { Description = "Search for a user by email address" };
        cmd.Options.Add(serverOption);
        cmd.Options.Add(apiKeyOption);
        cmd.Options.Add(emailOption);

        cmd.SetAction(async (ParseResult parseResult, CancellationToken ct) =>
        {
            string server = parseResult.GetValue(serverOption)!;
            string apiKey = parseResult.GetValue(apiKeyOption)!;
            string email = parseResult.GetValue(emailOption)!;

            using HttpClient client = CliHttpClient.Create(server, apiKey);
            try
            {
                string encodedEmail = Uri.EscapeDataString(email);
                string url = $"/api/v1/users?email={encodedEmail}";
                HttpResponseMessage response = await client.GetAsync(url, ct);

                if (response.IsSuccessStatusCode)
                {
                    string json = await response.Content.ReadAsStringAsync(ct);
                    JsonNode? node = JsonNode.Parse(json);
                    Console.WriteLine(node?.ToJsonString(PrettyPrint) ?? json);
                }
                else
                {
                    await PrintError(response, ct);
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

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    private static async Task PrintError(HttpResponseMessage response, CancellationToken ct)
    {
        string body = await response.Content.ReadAsStringAsync(ct);
        Console.Error.WriteLine($"Error {(int)response.StatusCode} {response.StatusCode}: {body}");
    }
}
