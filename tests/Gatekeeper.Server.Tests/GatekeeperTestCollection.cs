namespace Gatekeeper.Server.Tests;

/// <summary>
/// xUnit collection fixture to share a single WebApplicationFactory across all test classes.
/// This prevents Serilog "logger already frozen" errors that occur when creating multiple factories.
/// </summary>
[CollectionDefinition("Gatekeeper Integration Tests")]
public class GatekeeperTestCollection : ICollectionFixture<GatekeeperWebApplicationFactory>
{
    // This class has no code, and is never instantiated.
    // Its purpose is solely to define the collection and fixture.
}
