using System.CommandLine;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Gatekeeper.Cli.Commands;

/// <summary>
/// CLI commands for issuing OAuth tokens directly from the command line.
/// </summary>
public static class TokenCommand
{
    private static readonly JsonSerializerOptions PrettyPrint = new() { WriteIndented = true };

    /// <summary>
    /// Creates the <c>token</c> subcommand group with the <c>issue</c> sub-command.
    /// </summary>
    /// <returns>A configured <see cref="Command"/> instance.</returns>
    public static Command Create()
    {
        var command = new Command("token") { Description = "Manage and issue OAuth tokens" };

        command.Subcommands.Add(BuildIssueCommand());

        return command;
    }

    // -------------------------------------------------------------------------
    // token issue
    // -------------------------------------------------------------------------

    private static Command BuildIssueCommand()
    {
        var serverOption = new Option<string>("--server")
        {
            Description = "Gatekeeper server URL",
            DefaultValueFactory = _ => "http://localhost:5000"
        };

        var clientIdOption = new Option<string>("--client-id")
        {
            Description = "OAuth client ID",
            Required = true
        };

        var clientSecretOption = new Option<string>("--client-secret")
        {
            Description = "OAuth client secret",
            Required = true
        };

        var scopeOption = new Option<string>("--scope")
        {
            Description = "Space-separated list of requested scopes",
            DefaultValueFactory = _ => string.Empty
        };

        var cmd = new Command("issue")
        {
            Description = "Issue an access token using the client_credentials grant"
        };
        cmd.Options.Add(serverOption);
        cmd.Options.Add(clientIdOption);
        cmd.Options.Add(clientSecretOption);
        cmd.Options.Add(scopeOption);

        cmd.SetAction(
            async (ParseResult parseResult, CancellationToken ct) =>
            {
                string server = parseResult.GetValue(serverOption)!;
                string clientId = parseResult.GetValue(clientIdOption)!;
                string clientSecret = parseResult.GetValue(clientSecretOption)!;
                string scope = parseResult.GetValue(scopeOption)!;

                using HttpClient client = CliHttpClient.Create(server);
                try
                {
                    var formFields = new Dictionary<string, string>
                    {
                        ["grant_type"] = "client_credentials",
                        ["client_id"] = clientId,
                        ["client_secret"] = clientSecret,
                    };

                    if (!string.IsNullOrWhiteSpace(scope))
                    {
                        formFields["scope"] = scope;
                    }

                    using var form = new FormUrlEncodedContent(formFields);
                    HttpResponseMessage response = await client.PostAsync("/connect/token", form, ct);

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
                            $"Token request failed {(int)response.StatusCode} {response.StatusCode}: {body}");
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
