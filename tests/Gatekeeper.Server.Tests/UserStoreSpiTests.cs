using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using FluentAssertions;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Persistence;
using Gatekeeper.Infrastructure.Services;
using Microsoft.Extensions.DependencyInjection;

namespace Gatekeeper.Server.Tests;

/// <summary>
/// Integration tests for the Custom User Storage SPI (Phase 6, Stream 5).
/// Validates that <see cref="DatabaseUserStore"/> and <see cref="UserStoreFactory"/>
/// are correctly registered and behave as expected.
/// </summary>
[Collection("Gatekeeper Integration Tests")]
public sealed class UserStoreSpiTests
{
    private readonly GatekeeperWebApplicationFactory _factory;
    private readonly HttpClient _adminClient;
    private readonly HttpClient _publicClient;

    public UserStoreSpiTests(GatekeeperWebApplicationFactory factory)
    {
        _factory = factory;
        _adminClient = factory.CreateAdminClient();
        _publicClient = factory.CreatePublicClient();
    }

    // ── Helpers ────────────────────────────────────────────────────────

    /// <summary>Creates a user via the admin API and returns the user ID.</summary>
    private async Task<Guid> CreateAdminUserAsync(
        string? username = null,
        string? email = null,
        string? displayName = null)
    {
        string suffix = Guid.NewGuid().ToString("N")[..8];
        HttpResponseMessage response = await _adminClient.PostAsJsonAsync("/api/v1/users", new
        {
            Username = username ?? $"spi_user_{suffix}",
            Email = email ?? $"spi_{suffix}@test.local",
            Password = "SecurePassword123!",
            DisplayName = displayName ?? $"SPI Test User {suffix}"
        }, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.Created);
        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        return doc.RootElement.GetProperty("id").GetGuid();
    }

    // ── IUserStore / IUserStoreFactory DI Registration ─────────────────

    [Fact]
    public async Task UserStore_IsRegistered_AndResolvesToDatabaseUserStore()
    {
        using IServiceScope scope = _factory.Services.CreateScope();
        IServiceProvider sp = scope.ServiceProvider;

        IUserStore store = sp.GetRequiredService<IUserStore>();
        store.Should().BeOfType<DatabaseUserStore>();

        await Task.CompletedTask;
    }

    [Fact]
    public async Task UserStoreFactory_IsRegistered_AndReturnsDatabaseUserStore()
    {
        using IServiceScope scope = _factory.Services.CreateScope();
        IServiceProvider sp = scope.ServiceProvider;

        IUserStoreFactory factory = sp.GetRequiredService<IUserStoreFactory>();
        IUserStore store = factory.GetUserStore();
        store.Should().BeOfType<DatabaseUserStore>();

        await Task.CompletedTask;
    }

    // ── Register user → verify via admin GET /api/v1/users ─────────────

    [Fact]
    public async Task RegisterUser_CanBeFoundViaAdminList()
    {
        // Arrange — register a uniquely named user via auth endpoint
        string suffix = Guid.NewGuid().ToString("N")[..8];
        string username = $"spi_register_{suffix}";
        string email = $"spi_reg_{suffix}@test.local";

        HttpResponseMessage registerResponse = await _publicClient.PostAsJsonAsync("/api/v1/auth/register", new
        {
            Username = username,
            Email = email,
            Password = "SecurePassword123!",
            DisplayName = "SPI Register Test"
        }, TestJsonOptions.SnakeCase);

        registerResponse.StatusCode.Should().Be(HttpStatusCode.Created);

        // Act — list all users and find the registered user
        HttpResponseMessage listResponse = await _adminClient.GetAsync("/api/v1/users?pageSize=1000");
        listResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await listResponse.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement[] users = doc.RootElement.EnumerateArray().ToArray();

        // Assert — the registered user appears in the admin listing
        users.Should().Contain(u =>
            u.GetProperty("username").GetString() == username
            && u.GetProperty("email").GetString() == email);
    }

    // ── DatabaseUserStore.FindByUsernameAsync ──────────────────────────

    [Fact]
    public async Task FindByUsernameAsync_ExistingUser_ReturnsUser()
    {
        // Arrange
        string suffix = Guid.NewGuid().ToString("N")[..8];
        string username = $"spi_find_{suffix}";
        await CreateAdminUserAsync(username: username);

        // Act
        using IServiceScope scope = _factory.Services.CreateScope();
        IUserStore store = scope.ServiceProvider.GetRequiredService<IUserStore>();
        User? user = await store.FindByUsernameAsync(username, CancellationToken.None);

        // Assert
        user.Should().NotBeNull();
        user!.Username.Should().Be(username);
    }

    [Fact]
    public async Task FindByUsernameAsync_NonExistentUser_ReturnsNull()
    {
        using IServiceScope scope = _factory.Services.CreateScope();
        IUserStore store = scope.ServiceProvider.GetRequiredService<IUserStore>();

        User? user = await store.FindByUsernameAsync("nonexistent_spi_user_xyz", CancellationToken.None);
        user.Should().BeNull();
    }

    // ── DatabaseUserStore.FindByEmailAsync ─────────────────────────────

    [Fact]
    public async Task FindByEmailAsync_ExistingUser_ReturnsUser()
    {
        // Arrange
        string suffix = Guid.NewGuid().ToString("N")[..8];
        string email = $"spi_email_{suffix}@test.local";
        await CreateAdminUserAsync(email: email);

        // Act
        using IServiceScope scope = _factory.Services.CreateScope();
        IUserStore store = scope.ServiceProvider.GetRequiredService<IUserStore>();
        User? user = await store.FindByEmailAsync(email, CancellationToken.None);

        // Assert
        user.Should().NotBeNull();
        user!.Email.Should().Be(email);
    }

    // ── DatabaseUserStore.ExistsByEmailAsync ───────────────────────────

    [Fact]
    public async Task ExistsByEmailAsync_ExistingEmail_ReturnsTrue()
    {
        // Arrange
        string suffix = Guid.NewGuid().ToString("N")[..8];
        string email = $"spi_exists_{suffix}@test.local";
        await CreateAdminUserAsync(email: email);

        // Act
        using IServiceScope scope = _factory.Services.CreateScope();
        IUserStore store = scope.ServiceProvider.GetRequiredService<IUserStore>();
        bool exists = await store.ExistsByEmailAsync(email, CancellationToken.None);

        // Assert
        exists.Should().BeTrue();
    }

    [Fact]
    public async Task ExistsByEmailAsync_NonExistentEmail_ReturnsFalse()
    {
        using IServiceScope scope = _factory.Services.CreateScope();
        IUserStore store = scope.ServiceProvider.GetRequiredService<IUserStore>();

        bool exists = await store.ExistsByEmailAsync("nope_spi_xyz@nonexistent.local", CancellationToken.None);
        exists.Should().BeFalse();
    }

    // ── DatabaseUserStore.SearchAsync ──────────────────────────────────

    [Fact]
    public async Task SearchAsync_ByUsername_ReturnsMatchingUsers()
    {
        // Arrange — create a user with a unique prefix in the username
        string suffix = Guid.NewGuid().ToString("N")[..8];
        string username = $"spi_search_{suffix}";
        await CreateAdminUserAsync(username: username);

        // Act
        using IServiceScope scope = _factory.Services.CreateScope();
        IServiceProvider sp = scope.ServiceProvider;
        IUserStore store = sp.GetRequiredService<IUserStore>();

        // DefaultTenantProvider returns null in tests, so users created via HTTP API get TenantId = Guid.Empty
        IReadOnlyList<User> results = await store.SearchAsync(Guid.Empty, username, 1, 10, CancellationToken.None);

        // Assert
        results.Should().Contain(u => u.Username == username);
    }

    [Fact]
    public async Task SearchAsync_ByEmail_ReturnsMatchingUsers()
    {
        // Arrange
        string suffix = Guid.NewGuid().ToString("N")[..8];
        string email = $"spi_srch_{suffix}@test.local";
        await CreateAdminUserAsync(email: email);

        // Act
        using IServiceScope scope = _factory.Services.CreateScope();
        IServiceProvider sp = scope.ServiceProvider;
        IUserStore store = sp.GetRequiredService<IUserStore>();

        IReadOnlyList<User> results = await store.SearchAsync(Guid.Empty, $"spi_srch_{suffix}", 1, 10, CancellationToken.None);

        // Assert
        results.Should().Contain(u => u.Email == email);
    }

    [Fact]
    public async Task SearchAsync_ByDisplayName_ReturnsMatchingUsers()
    {
        // Arrange
        string suffix = Guid.NewGuid().ToString("N")[..8];
        string displayName = $"SPIDisplaySearch {suffix}";
        await CreateAdminUserAsync(displayName: displayName);

        // Act
        using IServiceScope scope = _factory.Services.CreateScope();
        IServiceProvider sp = scope.ServiceProvider;
        IUserStore store = sp.GetRequiredService<IUserStore>();

        IReadOnlyList<User> results = await store.SearchAsync(Guid.Empty, suffix, 1, 10, CancellationToken.None);

        // Assert
        results.Should().Contain(u => u.DisplayName == displayName);
    }

    [Fact]
    public async Task SearchAsync_NoMatch_ReturnsEmptyList()
    {
        using IServiceScope scope = _factory.Services.CreateScope();
        IServiceProvider sp = scope.ServiceProvider;
        IUserStore store = sp.GetRequiredService<IUserStore>();
        GatekeeperDbContext db = sp.GetRequiredService<GatekeeperDbContext>();
        Guid tenantId = db.Tenants.Select(t => t.Id).FirstOrDefault();

        IReadOnlyList<User> results = await store.SearchAsync(
            tenantId, "zzz_NOMATCH_spi_xyz_99999", 1, 10, CancellationToken.None);

        results.Should().BeEmpty();
    }

    [Fact]
    public async Task SearchAsync_Pagination_RespectsPageSizeLimit()
    {
        // Arrange — create 3 users with a shared prefix
        string suffix = Guid.NewGuid().ToString("N")[..8];
        string prefix = $"spi_page_{suffix}";
        await CreateAdminUserAsync(username: $"{prefix}_a", email: $"{prefix}_a@test.local");
        await CreateAdminUserAsync(username: $"{prefix}_b", email: $"{prefix}_b@test.local");
        await CreateAdminUserAsync(username: $"{prefix}_c", email: $"{prefix}_c@test.local");

        // Act — request page 1 with pageSize 2
        using IServiceScope scope = _factory.Services.CreateScope();
        IServiceProvider sp = scope.ServiceProvider;
        IUserStore store = sp.GetRequiredService<IUserStore>();
        GatekeeperDbContext db = sp.GetRequiredService<GatekeeperDbContext>();
        Guid tenantId = db.Tenants.Select(t => t.Id).FirstOrDefault();

        IReadOnlyList<User> page1 = await store.SearchAsync(tenantId, prefix, 1, 2, CancellationToken.None);

        // Assert — page 1 has at most 2 results
        page1.Count.Should().BeLessThanOrEqualTo(2);
        page1.Should().OnlyContain(u => u.Username.StartsWith(prefix));
    }

    // ── DatabaseUserStore.AuthenticateAsync ────────────────────────────

    [Fact]
    public async Task AuthenticateAsync_ExistingUsername_ReturnsUser()
    {
        // Arrange
        string suffix = Guid.NewGuid().ToString("N")[..8];
        string username = $"spi_auth_{suffix}";
        await CreateAdminUserAsync(username: username);

        // Act — AuthenticateAsync retrieves the user by username; password check is caller's responsibility
        using IServiceScope scope = _factory.Services.CreateScope();
        IUserStore store = scope.ServiceProvider.GetRequiredService<IUserStore>();
        User? user = await store.AuthenticateAsync(username, "ignored_by_store", CancellationToken.None);

        // Assert — store returned the user; caller would verify password separately
        user.Should().NotBeNull();
        user!.Username.Should().Be(username);
    }

    [Fact]
    public async Task AuthenticateAsync_NonExistentUsername_ReturnsNull()
    {
        using IServiceScope scope = _factory.Services.CreateScope();
        IUserStore store = scope.ServiceProvider.GetRequiredService<IUserStore>();

        User? user = await store.AuthenticateAsync("ghost_spi_user_xyz", "anything", CancellationToken.None);
        user.Should().BeNull();
    }

    // ── DatabaseUserStore.FindByIdAsync ────────────────────────────────

    [Fact]
    public async Task FindByIdAsync_ExistingUser_ReturnsUser()
    {
        // Arrange
        Guid userId = await CreateAdminUserAsync();

        // Act
        using IServiceScope scope = _factory.Services.CreateScope();
        IUserStore store = scope.ServiceProvider.GetRequiredService<IUserStore>();
        User? user = await store.FindByIdAsync(userId, CancellationToken.None);

        // Assert
        user.Should().NotBeNull();
        user!.Id.Should().Be(userId);
    }

    [Fact]
    public async Task FindByIdAsync_NonExistentId_ReturnsNull()
    {
        using IServiceScope scope = _factory.Services.CreateScope();
        IUserStore store = scope.ServiceProvider.GetRequiredService<IUserStore>();

        User? user = await store.FindByIdAsync(Guid.NewGuid(), CancellationToken.None);
        user.Should().BeNull();
    }

    // ── DatabaseUserStore.FindByExternalIdAsync ────────────────────────

    [Fact]
    public async Task FindByExternalIdAsync_UnknownProvider_ReturnsNull()
    {
        // The provider "nonexistent_idp" is not registered in the test database,
        // so the result should be null without any errors being thrown.
        using IServiceScope scope = _factory.Services.CreateScope();
        IUserStore store = scope.ServiceProvider.GetRequiredService<IUserStore>();

        User? user = await store.FindByExternalIdAsync(
            "nonexistent_idp", "external_subject_123", CancellationToken.None);

        user.Should().BeNull();
    }

    // ── DatabaseUserStore Create / Update / Delete ─────────────────────

    [Fact]
    public async Task CreateAsync_NewUser_PersistsAndReturnsUser()
    {
        string suffix = Guid.NewGuid().ToString("N")[..8];

        using IServiceScope scope = _factory.Services.CreateScope();
        IServiceProvider sp = scope.ServiceProvider;
        IUserStore store = sp.GetRequiredService<IUserStore>();
        GatekeeperDbContext db = sp.GetRequiredService<GatekeeperDbContext>();
        Guid tenantId = db.Tenants.Select(t => t.Id).FirstOrDefault();

        var newUser = new User
        {
            Id = Guid.NewGuid(),
            TenantId = tenantId,
            Username = $"spi_create_{suffix}",
            Email = $"spi_create_{suffix}@test.local",
            DisplayName = "SPI Create Test",
            Status = UserStatus.Active,
            IsActive = true
        };

        User created = await store.CreateAsync(newUser, CancellationToken.None);

        created.Id.Should().Be(newUser.Id);
        created.CreatedAt.Should().BeCloseTo(DateTimeOffset.UtcNow, TimeSpan.FromSeconds(5));
        created.UpdatedAt.Should().BeCloseTo(DateTimeOffset.UtcNow, TimeSpan.FromSeconds(5));

        // Verify persisted
        User? found = await store.FindByIdAsync(created.Id, CancellationToken.None);
        found.Should().NotBeNull();
        found!.Username.Should().Be(newUser.Username);
    }

    [Fact]
    public async Task UpdateAsync_ExistingUser_UpdatesDisplayName()
    {
        // Arrange
        string suffix = Guid.NewGuid().ToString("N")[..8];
        Guid userId = await CreateAdminUserAsync(username: $"spi_upd_{suffix}");

        // Act
        using IServiceScope scope = _factory.Services.CreateScope();
        IUserStore store = scope.ServiceProvider.GetRequiredService<IUserStore>();
        User? user = await store.FindByIdAsync(userId, CancellationToken.None);
        user.Should().NotBeNull();

        string updatedName = $"Updated Display {suffix}";
        user!.DisplayName = updatedName;
        User updated = await store.UpdateAsync(user, CancellationToken.None);

        // Assert
        updated.DisplayName.Should().Be(updatedName);
        updated.UpdatedAt.Should().BeCloseTo(DateTimeOffset.UtcNow, TimeSpan.FromSeconds(5));
    }

    [Fact]
    public async Task DeleteAsync_ExistingUser_RemovesFromStore()
    {
        // Arrange
        string suffix = Guid.NewGuid().ToString("N")[..8];
        Guid userId = await CreateAdminUserAsync(username: $"spi_del_{suffix}");

        // Act
        using IServiceScope scope = _factory.Services.CreateScope();
        IUserStore store = scope.ServiceProvider.GetRequiredService<IUserStore>();
        await store.DeleteAsync(userId, CancellationToken.None);

        // Assert — a second scope to avoid first-level cache
        using IServiceScope verifyScope = _factory.Services.CreateScope();
        IUserStore verifyStore = verifyScope.ServiceProvider.GetRequiredService<IUserStore>();
        User? deleted = await verifyStore.FindByIdAsync(userId, CancellationToken.None);
        deleted.Should().BeNull();
    }

    [Fact]
    public async Task DeleteAsync_NonExistentId_DoesNotThrow()
    {
        using IServiceScope scope = _factory.Services.CreateScope();
        IUserStore store = scope.ServiceProvider.GetRequiredService<IUserStore>();

        Func<Task> act = () => store.DeleteAsync(Guid.NewGuid(), CancellationToken.None);
        await act.Should().NotThrowAsync();
    }

    // ── UserStorageProvider enum ────────────────────────────────────────

    [Fact]
    public void UserStorageProvider_EnumHasExpectedValues()
    {
        Enum.IsDefined(typeof(UserStorageProvider), UserStorageProvider.Database).Should().BeTrue();
        Enum.IsDefined(typeof(UserStorageProvider), UserStorageProvider.Ldap).Should().BeTrue();
        Enum.IsDefined(typeof(UserStorageProvider), UserStorageProvider.Custom).Should().BeTrue();
    }
}
