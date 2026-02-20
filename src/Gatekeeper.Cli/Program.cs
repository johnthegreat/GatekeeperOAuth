using System.CommandLine;
using Gatekeeper.Cli.Commands;

var rootCommand = new RootCommand("Gatekeeper OAuth Server CLI tool");

rootCommand.Subcommands.Add(HealthCommand.Create());
rootCommand.Subcommands.Add(ClientCommand.Create());
rootCommand.Subcommands.Add(UserCommand.Create());
rootCommand.Subcommands.Add(TokenCommand.Create());
rootCommand.Subcommands.Add(ConfigCommand.Create());

return await rootCommand.Parse(args).InvokeAsync();
