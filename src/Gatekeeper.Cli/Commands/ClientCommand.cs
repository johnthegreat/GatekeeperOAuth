using System.CommandLine;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Gatekeeper.Cli.Commands;

/// <summary>
/// CLI commands for managing OAuth clients via the Gatekeeper Admin API.
/// </summary>
public static class ClientCommand
{
    private static readonly JsonSerializerOptions PrettyPrint = new() { WriteIndented = true };

    /// <summary>
    /// Creates the <c>client</c> subcommand group with <c>list</c>, <c>create</c>, and <c>delete</c> sub-commands.
    /// </summary>
    /// <returns>A configured <see cref="Command"/> instance.</returns>
    public static Command Create()
    {
        var command = new Command("client") { Description = "Manage OAuth clients" };

        command.Subcommands.Add(BuildListCommand());
        command.Subcommands.Add(BuildCreateCommand());
        command.Subcommands.Add(BuildDeleteCommand());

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
    // client list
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

        var cmd = new Command("list") { Description = "List registered OAuth clients" };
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
                string url = $"/api/v1/clients?page={page}&pageSize={pageSize}";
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
    // client create
    // -------------------------------------------------------------------------

    private static Command BuildCreateCommand()
    {
        var serverOption = BuildServerOption();
        var apiKeyOption = BuildApiKeyOption();

        var nameOption = new Option<string>("--name")
        {
            Description = "Human-readable client name",
            Required = true
        };

        var typeOption = new Option<string>("--type")
        {
            Description = "Client type: public or confidential",
            DefaultValueFactory = _ => "confidential"
        };

        var cmd = new Command("create") { Description = "Register a new OAuth client" };
        cmd.Options.Add(serverOption);
        cmd.Options.Add(apiKeyOption);
        cmd.Options.Add(nameOption);
        cmd.Options.Add(typeOption);

        cmd.SetAction(async (ParseResult parseResult, CancellationToken ct) =>
        {
            string server = parseResult.GetValue(serverOption)!;
            string apiKey = parseResult.GetValue(apiKeyOption)!;
            string name = parseResult.GetValue(nameOption)!;
            string type = parseResult.GetValue(typeOption)!;

            if (type is not ("public" or "confidential"))
            {
                Console.Error.WriteLine("--type must be 'public' or 'confidential'.");
                Environment.ExitCode = 1;
                return;
            }

            using HttpClient client = CliHttpClient.Create(server, apiKey);
            try
            {
                var payload = new { name, clientType = type };
                string requestJson = JsonSerializer.Serialize(payload);
                using var content = new StringContent(requestJson, Encoding.UTF8, "application/json");

                HttpResponseMessage response = await client.PostAsync("/api/v1/clients", content, ct);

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
    // client delete
    // -------------------------------------------------------------------------

    private static Command BuildDeleteCommand()
    {
        var serverOption = BuildServerOption();
        var apiKeyOption = BuildApiKeyOption();

        var idOption = new Option<Guid>("--id")
        {
            Description = "Client GUID to delete",
            Required = true
        };

        var cmd = new Command("delete") { Description = "Delete an OAuth client by ID" };
        cmd.Options.Add(serverOption);
        cmd.Options.Add(apiKeyOption);
        cmd.Options.Add(idOption);

        cmd.SetAction(async (ParseResult parseResult, CancellationToken ct) =>
        {
            string server = parseResult.GetValue(serverOption)!;
            string apiKey = parseResult.GetValue(apiKeyOption)!;
            Guid id = parseResult.GetValue(idOption);

            using HttpClient client = CliHttpClient.Create(server, apiKey);
            try
            {
                HttpResponseMessage response = await client.DeleteAsync($"/api/v1/clients/{id}", ct);

                if (response.IsSuccessStatusCode)
                {
                    Console.WriteLine($"Client {id} deleted successfully.");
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
