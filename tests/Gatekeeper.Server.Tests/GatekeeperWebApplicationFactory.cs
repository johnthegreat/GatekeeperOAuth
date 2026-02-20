using System.Collections.Concurrent;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Gatekeeper.Server.Tests;

/// <summary>
/// Custom WebApplicationFactory for integration testing.
/// Replaces Npgsql with InMemory database and configures test-safe settings.
/// Shared across all test classes via ICollectionFixture to prevent Serilog conflicts.
/// </summary>
public class GatekeeperWebApplicationFactory : WebApplicationFactory<Program>
{
    private readonly string _databaseName = $"GatekeeperTest_{Guid.NewGuid():N}";

    /// <summary>Test admin API key for X-Api-Key header.</summary>
    public const string TestAdminApiKey = "test-admin-api-key-for-integration-tests";

    /// <summary>Valid 32-byte KEK as 64 hex characters.</summary>
    public const string TestKek = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    /// <summary>Test issuer for JWT creation/validation.</summary>
    public const string TestIssuer = "https://test.gatekeeper.local";

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.ConfigureAppConfiguration((_, config) =>
        {
            config.AddInMemoryCollection(new Dictionary<string, string?>
            {
                // Dummy connection string — required by AddGatekeeperPersistence
                // but overridden by InMemory provider below.
                ["GATEKEEPER:Database:ConnectionString"] = "Host=localhost",
                ["GATEKEEPER:Security:KeyEncryptionKey"] = TestKek,
                ["GATEKEEPER:Admin:BootstrapApiKey"] = TestAdminApiKey,
                ["GATEKEEPER:Server:Issuer"] = TestIssuer,
                ["GATEKEEPER:Security:AccessTokenLifetimeMinutes"] = "5",
                ["GATEKEEPER:Security:AccountLockoutThreshold"] = "5",
                ["GATEKEEPER:Security:AccountLockoutDurationMinutes"] = "15",
                // Low Argon2 params for fast test execution
                ["GATEKEEPER:Security:Argon2MemoryMB"] = "16",
                ["GATEKEEPER:Security:Argon2Iterations"] = "1",
                ["GATEKEEPER:Security:Argon2Parallelism"] = "1",
                ["GATEKEEPER:Security:KeyRotationDays"] = "90",
                // High rate limits to avoid throttling in tests
                ["GATEKEEPER:RateLimiting:RequestsPerMinute"] = "10000",
                ["GATEKEEPER:RateLimiting:AuthEndpointRequestsPerMinute"] = "10000",
                // Enable DCR for integration tests
                ["GATEKEEPER:Dcr:Enabled"] = "true",
                // Disable HIBP breach checks to avoid external HTTP calls in tests
                ["GATEKEEPER:Security:CheckPasswordBreaches"] = "false",
            });
        });

        builder.ConfigureServices(services =>
        {
            // Remove ALL DbContext and EF Core registrations to prevent
            // dual database provider conflict (Npgsql + InMemory).
            // RemoveAll is more thorough than SingleOrDefault + Remove.
            services.RemoveAll<DbContextOptions<GatekeeperDbContext>>();
            services.RemoveAll<DbContextOptions>();
            services.RemoveAll<GatekeeperDbContext>();

            // Build InMemory options directly (avoids AddDbContext re-registration issues)
            DbContextOptions<GatekeeperDbContext> inMemoryOptions =
                new DbContextOptionsBuilder<GatekeeperDbContext>()
                    .UseInMemoryDatabase(_databaseName)
                    .Options;

            services.AddSingleton(inMemoryOptions);
            services.AddSingleton<DbContextOptions>(inMemoryOptions);
            services.AddScoped<GatekeeperDbContext>();

            // Replace CSRF provider with always-valid test implementation
            services.RemoveAll<ICsrfTokenProvider>();
            services.AddSingleton<ICsrfTokenProvider, AlwaysValidCsrfTokenProvider>();

            // Replace breached password service with no-op to avoid external HTTP calls
            services.RemoveAll<IBreachedPasswordService>();
            services.AddSingleton<IBreachedPasswordService, NeverBreachedPasswordService>();

            // Replace notification provider with test implementation
            services.RemoveAll<INotificationProvider>();
            services.AddSingleton<TestNotificationProvider>();
            services.AddSingleton<INotificationProvider>(sp =>
                sp.GetRequiredService<TestNotificationProvider>());

            // Replace SMS provider with test implementation to prevent Twilio calls
            services.RemoveAll<ISmsProvider>();
            services.AddSingleton<ISmsProvider, TestSmsProvider>();

            // Replace hook executor with logging no-op to prevent external HTTP calls during tests.
            // Hook definitions persist in the shared InMemory DB across tests; without this,
            // unrelated tests triggering events would fire real webhook HTTP requests with retries.
            services.RemoveAll<IHookExecutor>();
            services.AddScoped<IHookExecutor, LoggingNoOpHookExecutor>();
        });
    }

    /// <summary>
    /// Creates an HttpClient with the admin API key header pre-configured.
    /// </summary>
    public HttpClient CreateAdminClient()
    {
        HttpClient client = CreateClient();
        client.DefaultRequestHeaders.Add("X-Api-Key", TestAdminApiKey);
        client.DefaultRequestHeaders.Add("X-CSRF-Token", "test-csrf");
        return client;
    }

    /// <summary>
    /// Creates an HttpClient without admin API key (for public endpoint testing).
    /// </summary>
    public HttpClient CreatePublicClient()
    {
        HttpClient client = CreateClient();
        client.DefaultRequestHeaders.Add("X-CSRF-Token", "test-csrf");
        return client;
    }

    /// <summary>
    /// Gets the test notification provider to inspect sent messages.
    /// </summary>
    public TestNotificationProvider GetTestNotificationProvider()
    {
        return Services.GetRequiredService<TestNotificationProvider>();
    }

    /// <summary>
    /// CSRF provider that accepts any token value. Used in tests to bypass
    /// CSRF validation without modifying the middleware pipeline.
    /// </summary>
    private sealed class AlwaysValidCsrfTokenProvider : ICsrfTokenProvider
    {
        public Task<string> GenerateTokenAsync(string bindingKey, CancellationToken ct)
            => Task.FromResult("test-csrf-token");

        public Task<bool> ValidateTokenAsync(string token, string bindingKey, CancellationToken ct)
            => Task.FromResult(true);
    }
}

/// <summary>
/// Test notification provider that captures sent messages for verification.
/// </summary>
public sealed class TestNotificationProvider : INotificationProvider
{
    public string Channel => "email";

    public ConcurrentBag<(string Recipient, string Subject, string Body)> SentMessages { get; } = [];

    public Task SendAsync(string recipient, string subject, string body, CancellationToken ct)
    {
        SentMessages.Add((recipient, subject, body));
        return Task.CompletedTask;
    }
}

/// <summary>
/// Stub breached password service that always reports passwords as safe.
/// Prevents external HTTP calls to HIBP during integration tests.
/// </summary>
public sealed class NeverBreachedPasswordService : IBreachedPasswordService
{
    public Task<bool> IsPasswordBreachedAsync(string password, CancellationToken ct)
        => Task.FromResult(false);

    public Task<int> GetBreachCountAsync(string password, CancellationToken ct)
        => Task.FromResult(0);
}

/// <summary>
/// Test SMS provider that succeeds without sending real SMS messages.
/// </summary>
public sealed class TestSmsProvider : ISmsProvider
{
    public Task SendSmsAsync(string phoneNumber, string message, CancellationToken ct = default)
        => Task.CompletedTask;
}

/// <summary>
/// No-op hook executor that records execution logs but does not make HTTP calls.
/// Prevents real webhook HTTP requests during integration tests while still
/// persisting HookExecution records so that log-related tests pass.
/// </summary>
public sealed class LoggingNoOpHookExecutor : IHookExecutor
{
    private readonly GatekeeperDbContext _db;

    public LoggingNoOpHookExecutor(GatekeeperDbContext db)
    {
        _db = db;
    }

    public async Task<HookExecutionResult> ExecuteAsync(
        HookDefinition hook, HookPayload payload, CancellationToken ct)
    {
        var result = new HookExecutionResult(
            Success: true,
            HttpStatusCode: 200,
            ResponseBody: null,
            ErrorMessage: null,
            Duration: TimeSpan.FromMilliseconds(1));

        // Persist an execution log so that log-querying tests pass.
        var execution = new HookExecution
        {
            Id = Guid.NewGuid(),
            HookDefinitionId = hook.Id,
            EventType = hook.EventType,
            HttpStatusCode = result.HttpStatusCode,
            Success = result.Success,
            AttemptNumber = 1,
            ErrorMessage = result.ErrorMessage,
            Duration = result.Duration,
            ExecutedAt = DateTime.UtcNow
        };

        _db.HookExecutions.Add(execution);
        await _db.SaveChangesAsync(ct);

        return result;
    }
}

