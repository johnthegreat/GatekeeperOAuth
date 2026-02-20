using System.IdentityModel.Tokens.Jwt;
using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using FluentAssertions;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Gatekeeper.Server.Tests;

/// <summary>
/// Integration tests for the JWT Bearer grant type (RFC 7523 §2.1) and
/// JWT client assertion authentication (RFC 7523 §2.2).
/// </summary>
[Collection("Gatekeeper Integration Tests")]
public sealed class JwtBearerGrantTests : IAsyncLifetime
{
    private readonly GatekeeperWebApplicationFactory _factory;
    private HttpClient _client = null!;

    private string _testClientId = null!;
    private string _testClientSecret = null!;
    private ECDsa _signingKey = null!;
    private JsonWebKey _publicJwk = null!;

    private Guid _testUserId;
    private string _testUserEmail = null!;

    public JwtBearerGrantTests(GatekeeperWebApplicationFactory factory)
    {
        _factory = factory;
    }

    /// <inheritdoc />
    public async Task InitializeAsync()
    {
        _client = _factory.CreateClient();
        _client.DefaultRequestHeaders.Add("X-CSRF-Token", "test-csrf");

        // Generate an EC key pair for signing assertions.
        _signingKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var ecdsaSecurityKey = new ECDsaSecurityKey(_signingKey) { KeyId = Guid.NewGuid().ToString("N") };
        _publicJwk = JsonWebKeyConverter.ConvertFromECDsaSecurityKey(ecdsaSecurityKey);

        // Build the JWKS JSON containing only the public key.
        string jwksJson = JsonSerializer.Serialize(new
        {
            keys = new[]
            {
                new
                {
                    kty = _publicJwk.Kty,
                    crv = _publicJwk.Crv,
                    x = _publicJwk.X,
                    y = _publicJwk.Y,
                    kid = _publicJwk.Kid,
                    use = "sig",
                    alg = "ES256"
                }
            }
        });

        using IServiceScope scope = _factory.Services.CreateScope();
        GatekeeperDbContext db = scope.ServiceProvider.GetRequiredService<GatekeeperDbContext>();
        IPasswordHasher passwordHasher = scope.ServiceProvider.GetRequiredService<IPasswordHasher>();
        IKeyManager keyManager = scope.ServiceProvider.GetRequiredService<IKeyManager>();

        // Ensure a server signing key exists.
        await keyManager.GetActiveSigningKeyAsync(SigningAlgorithm.ES256, CancellationToken.None);

        // Seed a test client with jwt-bearer grant enabled and JWKS registered.
        _testClientId = $"jwt-bearer-client-{Guid.NewGuid():N}";
        _testClientSecret = "jwt-bearer-test-secret-12345";

        // Seed a scope for the client.
        var testScope = new Scope
        {
            Id = Guid.NewGuid(),
            TenantId = Guid.Empty,
            Name = $"jwt-bearer-scope-{Guid.NewGuid():N}",
            DisplayName = "JWT Bearer Test Scope",
            IsActive = true,
            CreatedAt = DateTimeOffset.UtcNow,
            UpdatedAt = DateTimeOffset.UtcNow
        };
        db.Scopes.Add(testScope);

        var client = new Client
        {
            Id = Guid.NewGuid(),
            TenantId = Guid.Empty,
            ClientId = _testClientId,
            ClientName = "JWT Bearer Test Client",
            ClientType = ClientType.Confidential,
            IsActive = true,
            RequireClientSecret = true,
            AllowedGrantTypes = "client_credentials,urn:ietf:params:oauth:grant-type:jwt-bearer",
            AllowedClientAssertionTypes = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            AccessTokenLifetimeSeconds = 300,
            Jwks = jwksJson,
            CreatedAt = DateTimeOffset.UtcNow,
            UpdatedAt = DateTimeOffset.UtcNow,
        };

        client.Secrets.Add(new ClientSecret
        {
            Id = Guid.NewGuid(),
            HashedValue = passwordHasher.HashPassword(_testClientSecret),
            Description = "JWT bearer test secret",
            IsActive = true,
            CreatedAt = DateTimeOffset.UtcNow,
        });

        client.Scopes.Add(new ClientScope
        {
            Id = Guid.NewGuid(),
            ScopeId = testScope.Id,
        });

        db.Clients.Add(client);

        // Seed a test user.
        _testUserId = Guid.NewGuid();
        _testUserEmail = $"jwtbeareruser-{Guid.NewGuid():N}@test.local";

        var user = new User
        {
            Id = _testUserId,
            TenantId = Guid.Empty,
            Username = _testUserEmail,
            Email = _testUserEmail,
            EmailVerified = true,
            IsActive = true,
            Status = UserStatus.Active,
            CreatedAt = DateTimeOffset.UtcNow,
            UpdatedAt = DateTimeOffset.UtcNow,
        };

        db.Users.Add(user);
        await db.SaveChangesAsync();
    }

    /// <inheritdoc />
    public Task DisposeAsync()
    {
        _signingKey.Dispose();
        return Task.CompletedTask;
    }

    // ── Helper: Create a JWT assertion ──────────────────────────────

    private string CreateJwtAssertion(
        string issuer,
        string subject,
        string audience,
        string? jti = null,
        DateTimeOffset? expiresAt = null,
        DateTimeOffset? issuedAt = null)
    {
        var ecdsaKey = new ECDsaSecurityKey(_signingKey) { KeyId = _publicJwk.Kid };
        var signingCreds = new SigningCredentials(ecdsaKey, SecurityAlgorithms.EcdsaSha256);

        var now = DateTimeOffset.UtcNow;
        var descriptor = new SecurityTokenDescriptor
        {
            Issuer = issuer,
            Audience = audience,
            Subject = new System.Security.Claims.ClaimsIdentity(new[]
            {
                new System.Security.Claims.Claim("sub", subject),
            }),
            IssuedAt = (issuedAt ?? now).UtcDateTime,
            Expires = (expiresAt ?? now.AddMinutes(5)).UtcDateTime,
            SigningCredentials = signingCreds,
            Claims = new Dictionary<string, object>
            {
                ["jti"] = jti ?? Guid.NewGuid().ToString()
            }
        };

        var handler = new JsonWebTokenHandler();
        return handler.CreateToken(descriptor);
    }

    // ── 1. JWT Bearer Grant — Happy Path ────────────────────────────

    /// <summary>
    /// A valid JWT bearer assertion with a known user subject should return an access token.
    /// </summary>
    [Fact]
    public async Task JwtBearerGrant_ValidAssertion_ReturnsAccessToken()
    {
        string assertion = CreateJwtAssertion(
            issuer: _testClientId,
            subject: _testUserId.ToString(),
            audience: GatekeeperWebApplicationFactory.TestIssuer);

        var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "urn:ietf:params:oauth:grant-type:jwt-bearer",
            ["assertion"] = assertion,
            ["client_id"] = _testClientId,
            ["client_secret"] = _testClientSecret,
        });

        HttpResponseMessage response = await _client.PostAsync("/connect/token", content);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);

        doc.RootElement.GetProperty("access_token").GetString().Should().NotBeNullOrWhiteSpace();
        doc.RootElement.GetProperty("token_type").GetString().Should().Be("Bearer");
        doc.RootElement.GetProperty("expires_in").GetInt32().Should().BeGreaterThan(0);
    }

    // ── 2. JWT Bearer Grant — Client as Subject ─────────────────────

    /// <summary>
    /// When the assertion sub equals the client_id, the grant should succeed
    /// with the client as the subject (no user lookup).
    /// </summary>
    [Fact]
    public async Task JwtBearerGrant_ClientAsSubject_ReturnsAccessToken()
    {
        string assertion = CreateJwtAssertion(
            issuer: _testClientId,
            subject: _testClientId,
            audience: $"{GatekeeperWebApplicationFactory.TestIssuer}/connect/token");

        var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "urn:ietf:params:oauth:grant-type:jwt-bearer",
            ["assertion"] = assertion,
            ["client_id"] = _testClientId,
            ["client_secret"] = _testClientSecret,
        });

        HttpResponseMessage response = await _client.PostAsync("/connect/token", content);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);

        doc.RootElement.GetProperty("access_token").GetString().Should().NotBeNullOrWhiteSpace();
    }

    // ── 3. Expired Assertion ────────────────────────────────────────

    /// <summary>
    /// An expired JWT bearer assertion should be rejected with invalid_grant.
    /// </summary>
    [Fact]
    public async Task JwtBearerGrant_ExpiredAssertion_ReturnsInvalidGrant()
    {
        string assertion = CreateJwtAssertion(
            issuer: _testClientId,
            subject: _testUserId.ToString(),
            audience: GatekeeperWebApplicationFactory.TestIssuer,
            expiresAt: DateTimeOffset.UtcNow.AddMinutes(-10),
            issuedAt: DateTimeOffset.UtcNow.AddMinutes(-15));

        var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "urn:ietf:params:oauth:grant-type:jwt-bearer",
            ["assertion"] = assertion,
            ["client_id"] = _testClientId,
            ["client_secret"] = _testClientSecret,
        });

        HttpResponseMessage response = await _client.PostAsync("/connect/token", content);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);

        doc.RootElement.GetProperty("error").GetString().Should().Be("invalid_grant");
    }

    // ── 4. Replayed jti ─────────────────────────────────────────────

    /// <summary>
    /// Using the same jti twice should be rejected (replay detection).
    /// </summary>
    [Fact]
    public async Task JwtBearerGrant_ReplayedJti_ReturnsInvalidGrant()
    {
        string fixedJti = Guid.NewGuid().ToString();

        // First request should succeed.
        string assertion1 = CreateJwtAssertion(
            issuer: _testClientId,
            subject: _testUserId.ToString(),
            audience: GatekeeperWebApplicationFactory.TestIssuer,
            jti: fixedJti);

        var content1 = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "urn:ietf:params:oauth:grant-type:jwt-bearer",
            ["assertion"] = assertion1,
            ["client_id"] = _testClientId,
            ["client_secret"] = _testClientSecret,
        });

        HttpResponseMessage response1 = await _client.PostAsync("/connect/token", content1);
        response1.StatusCode.Should().Be(HttpStatusCode.OK);

        // Second request with same jti should fail.
        string assertion2 = CreateJwtAssertion(
            issuer: _testClientId,
            subject: _testUserId.ToString(),
            audience: GatekeeperWebApplicationFactory.TestIssuer,
            jti: fixedJti);

        var content2 = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "urn:ietf:params:oauth:grant-type:jwt-bearer",
            ["assertion"] = assertion2,
            ["client_id"] = _testClientId,
            ["client_secret"] = _testClientSecret,
        });

        HttpResponseMessage response2 = await _client.PostAsync("/connect/token", content2);

        response2.StatusCode.Should().Be(HttpStatusCode.BadRequest);

        string json = await response2.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);

        doc.RootElement.GetProperty("error").GetString().Should().Be("invalid_grant");
        doc.RootElement.GetProperty("error_description").GetString()
            .Should().Contain("jti");
    }

    // ── 5. Invalid Audience ─────────────────────────────────────────

    /// <summary>
    /// An assertion with an invalid audience should be rejected.
    /// </summary>
    [Fact]
    public async Task JwtBearerGrant_InvalidAudience_ReturnsInvalidGrant()
    {
        string assertion = CreateJwtAssertion(
            issuer: _testClientId,
            subject: _testUserId.ToString(),
            audience: "https://wrong-audience.example.com");

        var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "urn:ietf:params:oauth:grant-type:jwt-bearer",
            ["assertion"] = assertion,
            ["client_id"] = _testClientId,
            ["client_secret"] = _testClientSecret,
        });

        HttpResponseMessage response = await _client.PostAsync("/connect/token", content);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);

        doc.RootElement.GetProperty("error").GetString().Should().Be("invalid_grant");
    }

    // ── 6. Unknown Subject ──────────────────────────────────────────

    /// <summary>
    /// An assertion with a subject that doesn't match any user should be rejected.
    /// </summary>
    [Fact]
    public async Task JwtBearerGrant_UnknownSubject_ReturnsInvalidGrant()
    {
        string assertion = CreateJwtAssertion(
            issuer: _testClientId,
            subject: Guid.NewGuid().ToString(), // Non-existent user ID
            audience: GatekeeperWebApplicationFactory.TestIssuer);

        var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "urn:ietf:params:oauth:grant-type:jwt-bearer",
            ["assertion"] = assertion,
            ["client_id"] = _testClientId,
            ["client_secret"] = _testClientSecret,
        });

        HttpResponseMessage response = await _client.PostAsync("/connect/token", content);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);

        doc.RootElement.GetProperty("error").GetString().Should().Be("invalid_grant");
        doc.RootElement.GetProperty("error_description").GetString()
            .Should().Contain("subject");
    }

    // ── 7. Missing Assertion Parameter ──────────────────────────────

    /// <summary>
    /// Omitting the assertion parameter should return invalid_request.
    /// </summary>
    [Fact]
    public async Task JwtBearerGrant_MissingAssertion_ReturnsInvalidRequest()
    {
        var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "urn:ietf:params:oauth:grant-type:jwt-bearer",
            ["client_id"] = _testClientId,
            ["client_secret"] = _testClientSecret,
        });

        HttpResponseMessage response = await _client.PostAsync("/connect/token", content);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);

        doc.RootElement.GetProperty("error").GetString().Should().Be("invalid_request");
    }

    // ── 8. Wrong Signing Key ────────────────────────────────────────

    /// <summary>
    /// An assertion signed with an unregistered key should be rejected.
    /// </summary>
    [Fact]
    public async Task JwtBearerGrant_WrongSigningKey_ReturnsInvalidGrant()
    {
        // Create a different key that is NOT registered in the client's JWKS.
        using ECDsa wrongKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var wrongSecurityKey = new ECDsaSecurityKey(wrongKey) { KeyId = "wrong-key-id" };
        var wrongCreds = new SigningCredentials(wrongSecurityKey, SecurityAlgorithms.EcdsaSha256);

        var descriptor = new SecurityTokenDescriptor
        {
            Issuer = _testClientId,
            Audience = GatekeeperWebApplicationFactory.TestIssuer,
            Subject = new System.Security.Claims.ClaimsIdentity(new[]
            {
                new System.Security.Claims.Claim("sub", _testUserId.ToString()),
            }),
            IssuedAt = DateTime.UtcNow,
            Expires = DateTime.UtcNow.AddMinutes(5),
            SigningCredentials = wrongCreds,
            Claims = new Dictionary<string, object> { ["jti"] = Guid.NewGuid().ToString() }
        };

        var handler = new JsonWebTokenHandler();
        string assertion = handler.CreateToken(descriptor);

        var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "urn:ietf:params:oauth:grant-type:jwt-bearer",
            ["assertion"] = assertion,
            ["client_id"] = _testClientId,
            ["client_secret"] = _testClientSecret,
        });

        HttpResponseMessage response = await _client.PostAsync("/connect/token", content);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);

        doc.RootElement.GetProperty("error").GetString().Should().Be("invalid_grant");
    }

    // ── 9. Unauthorized Client ──────────────────────────────────────

    /// <summary>
    /// A client without jwt-bearer in its allowed grant types should be rejected.
    /// </summary>
    [Fact]
    public async Task JwtBearerGrant_UnauthorizedClient_ReturnsUnauthorizedClient()
    {
        // Create a client that does NOT have jwt-bearer in its allowed grant types.
        string limitedClientId = $"no-jwt-bearer-{Guid.NewGuid():N}";
        string limitedSecret = "limited-secret-12345";

        using (IServiceScope scope = _factory.Services.CreateScope())
        {
            GatekeeperDbContext db = scope.ServiceProvider.GetRequiredService<GatekeeperDbContext>();
            IPasswordHasher passwordHasher = scope.ServiceProvider.GetRequiredService<IPasswordHasher>();

            var limitedClient = new Client
            {
                Id = Guid.NewGuid(),
                TenantId = Guid.Empty,
                ClientId = limitedClientId,
                ClientName = "Limited Client",
                ClientType = ClientType.Confidential,
                IsActive = true,
                RequireClientSecret = true,
                AllowedGrantTypes = "client_credentials", // No jwt-bearer!
                AccessTokenLifetimeSeconds = 300,
                CreatedAt = DateTimeOffset.UtcNow,
                UpdatedAt = DateTimeOffset.UtcNow,
            };

            limitedClient.Secrets.Add(new ClientSecret
            {
                Id = Guid.NewGuid(),
                HashedValue = passwordHasher.HashPassword(limitedSecret),
                Description = "Limited test secret",
                IsActive = true,
                CreatedAt = DateTimeOffset.UtcNow,
            });

            db.Clients.Add(limitedClient);
            await db.SaveChangesAsync();
        }

        string assertion = CreateJwtAssertion(
            issuer: limitedClientId,
            subject: _testUserId.ToString(),
            audience: GatekeeperWebApplicationFactory.TestIssuer);

        var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "urn:ietf:params:oauth:grant-type:jwt-bearer",
            ["assertion"] = assertion,
            ["client_id"] = limitedClientId,
            ["client_secret"] = limitedSecret,
        });

        HttpResponseMessage response = await _client.PostAsync("/connect/token", content);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);

        doc.RootElement.GetProperty("error").GetString().Should().Be("unauthorized_client");
    }

    // ── 10. Missing jti Claim ───────────────────────────────────────

    /// <summary>
    /// An assertion without a jti claim should be rejected.
    /// </summary>
    [Fact]
    public async Task JwtBearerGrant_MissingJti_ReturnsInvalidGrant()
    {
        var ecdsaKey = new ECDsaSecurityKey(_signingKey) { KeyId = _publicJwk.Kid };
        var signingCreds = new SigningCredentials(ecdsaKey, SecurityAlgorithms.EcdsaSha256);

        // Create JWT without jti claim.
        var descriptor = new SecurityTokenDescriptor
        {
            Issuer = _testClientId,
            Audience = GatekeeperWebApplicationFactory.TestIssuer,
            Subject = new System.Security.Claims.ClaimsIdentity(new[]
            {
                new System.Security.Claims.Claim("sub", _testUserId.ToString()),
            }),
            IssuedAt = DateTime.UtcNow,
            Expires = DateTime.UtcNow.AddMinutes(5),
            SigningCredentials = signingCreds,
            // Intentionally no jti
        };

        var handler = new JsonWebTokenHandler();
        string assertion = handler.CreateToken(descriptor);

        var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "urn:ietf:params:oauth:grant-type:jwt-bearer",
            ["assertion"] = assertion,
            ["client_id"] = _testClientId,
            ["client_secret"] = _testClientSecret,
        });

        HttpResponseMessage response = await _client.PostAsync("/connect/token", content);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);

        doc.RootElement.GetProperty("error").GetString().Should().Be("invalid_grant");
    }

    // ── 11. Private Key JWT Client Authentication ───────────────────

    /// <summary>
    /// A client authenticating with private_key_jwt (client_assertion) should
    /// be able to obtain tokens without client_secret.
    /// </summary>
    [Fact]
    public async Task PrivateKeyJwt_ClientAuthentication_ReturnsAccessToken()
    {
        string clientAssertion = CreateJwtAssertion(
            issuer: _testClientId,
            subject: _testClientId,
            audience: $"{GatekeeperWebApplicationFactory.TestIssuer}/connect/token");

        var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials",
            ["client_assertion_type"] = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            ["client_assertion"] = clientAssertion,
        });

        HttpResponseMessage response = await _client.PostAsync("/connect/token", content);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);

        doc.RootElement.GetProperty("access_token").GetString().Should().NotBeNullOrWhiteSpace();
        doc.RootElement.GetProperty("token_type").GetString().Should().Be("Bearer");
    }

    // ── 12. Discovery Includes jwt-bearer Grant Type ────────────────

    /// <summary>
    /// The OIDC discovery endpoint should advertise jwt-bearer in grant_types_supported
    /// and private_key_jwt in token_endpoint_auth_methods_supported.
    /// </summary>
    [Fact]
    public async Task Discovery_IncludesJwtBearerAndPrivateKeyJwt()
    {
        HttpResponseMessage response = await _client.GetAsync("/.well-known/openid-configuration");

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);

        // Check grant_types_supported includes jwt-bearer.
        JsonElement grantTypes = doc.RootElement.GetProperty("grant_types_supported");
        grantTypes.EnumerateArray()
            .Select(e => e.GetString())
            .Should().Contain("urn:ietf:params:oauth:grant-type:jwt-bearer");

        // Check token_endpoint_auth_methods_supported includes private_key_jwt.
        JsonElement authMethods = doc.RootElement.GetProperty("token_endpoint_auth_methods_supported");
        authMethods.EnumerateArray()
            .Select(e => e.GetString())
            .Should().Contain("private_key_jwt");
    }

    // ── 13. User Subject by Email ───────────────────────────────────

    /// <summary>
    /// A JWT bearer assertion using an email address as subject should resolve the user.
    /// </summary>
    [Fact]
    public async Task JwtBearerGrant_EmailSubject_ReturnsAccessToken()
    {
        string assertion = CreateJwtAssertion(
            issuer: _testClientId,
            subject: _testUserEmail,
            audience: GatekeeperWebApplicationFactory.TestIssuer);

        var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "urn:ietf:params:oauth:grant-type:jwt-bearer",
            ["assertion"] = assertion,
            ["client_id"] = _testClientId,
            ["client_secret"] = _testClientSecret,
        });

        HttpResponseMessage response = await _client.PostAsync("/connect/token", content);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);

        doc.RootElement.GetProperty("access_token").GetString().Should().NotBeNullOrWhiteSpace();
    }

    // ── 14. Scope Narrowing ─────────────────────────────────────────

    /// <summary>
    /// Requesting a scope that the client is not authorized for should fail.
    /// </summary>
    [Fact]
    public async Task JwtBearerGrant_InvalidScope_ReturnsInvalidScope()
    {
        string assertion = CreateJwtAssertion(
            issuer: _testClientId,
            subject: _testUserId.ToString(),
            audience: GatekeeperWebApplicationFactory.TestIssuer);

        var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "urn:ietf:params:oauth:grant-type:jwt-bearer",
            ["assertion"] = assertion,
            ["client_id"] = _testClientId,
            ["client_secret"] = _testClientSecret,
            ["scope"] = "not-allowed-scope",
        });

        HttpResponseMessage response = await _client.PostAsync("/connect/token", content);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);

        doc.RootElement.GetProperty("error").GetString().Should().Be("invalid_scope");
    }
}
