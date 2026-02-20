using FluentAssertions;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Infrastructure.Federation;
using Microsoft.Extensions.DependencyInjection;

namespace Gatekeeper.Server.Tests;

/// <summary>
/// Integration tests for Phase 6.45-6.46 Social Provider Claim Mappers:
/// LinkedIn and Facebook.
/// Covers claim mapping, graceful null/missing handling, and DI registration.
/// </summary>
[Collection("Gatekeeper Integration Tests")]
public sealed class SocialProviderTests
{
    private readonly GatekeeperWebApplicationFactory _factory;

    public SocialProviderTests(GatekeeperWebApplicationFactory factory)
    {
        _factory = factory;
    }

    // ─────────────────────────────────────────────────────────────
    // DI Registration
    // ─────────────────────────────────────────────────────────────

    [Fact]
    public void LinkedInMapper_IsRegisteredInDI()
    {
        using IServiceScope scope = _factory.Services.CreateScope();
        IEnumerable<IClaimMapper> mappers = scope.ServiceProvider.GetRequiredService<IEnumerable<IClaimMapper>>();

        mappers.Should().Contain(m => m.ProviderName == "linkedin");
    }

    [Fact]
    public void FacebookMapper_IsRegisteredInDI()
    {
        using IServiceScope scope = _factory.Services.CreateScope();
        IEnumerable<IClaimMapper> mappers = scope.ServiceProvider.GetRequiredService<IEnumerable<IClaimMapper>>();

        mappers.Should().Contain(m => m.ProviderName == "facebook");
    }

    [Fact]
    public void LinkedInMapper_CanBeResolvedDirectly()
    {
        using IServiceScope scope = _factory.Services.CreateScope();
        IEnumerable<IClaimMapper> mappers = scope.ServiceProvider.GetRequiredService<IEnumerable<IClaimMapper>>();

        IClaimMapper? linkedInMapper = mappers.FirstOrDefault(m => m.ProviderName == "linkedin");
        linkedInMapper.Should().NotBeNull();
        linkedInMapper.Should().BeOfType<LinkedInMapper>();
    }

    [Fact]
    public void FacebookMapper_CanBeResolvedDirectly()
    {
        using IServiceScope scope = _factory.Services.CreateScope();
        IEnumerable<IClaimMapper> mappers = scope.ServiceProvider.GetRequiredService<IEnumerable<IClaimMapper>>();

        IClaimMapper? facebookMapper = mappers.FirstOrDefault(m => m.ProviderName == "facebook");
        facebookMapper.Should().NotBeNull();
        facebookMapper.Should().BeOfType<FacebookMapper>();
    }

    // ─────────────────────────────────────────────────────────────
    // LinkedIn — OIDC userinfo-style claims
    // ─────────────────────────────────────────────────────────────

    [Fact]
    public void LinkedInMapper_MapsOidcUserinfoClaims_ToStandardClaims()
    {
        var mapper = new LinkedInMapper();
        var rawClaims = new Dictionary<string, object>
        {
            ["sub"] = "urn:li:person:abc123",
            ["given_name"] = "Jane",
            ["family_name"] = "Doe",
            ["name"] = "Jane Doe",
            ["email"] = "jane.doe@example.com",
            ["picture"] = "https://media.licdn.com/dms/image/photo.jpg",
            ["email_verified"] = true,
            ["locale"] = "en_US"
        };

        MappedClaims result = mapper.MapClaims(rawClaims);

        result.Subject.Should().Be("urn:li:person:abc123");
        result.Email.Should().Be("jane.doe@example.com");
        result.Name.Should().Be("Jane Doe");
        result.AdditionalClaims.Should().NotBeNull();
        result.AdditionalClaims!["given_name"].Should().Be("Jane");
        result.AdditionalClaims!["family_name"].Should().Be("Doe");
        result.AdditionalClaims!["picture"].Should().Be("https://media.licdn.com/dms/image/photo.jpg");
        result.AdditionalClaims!["email_verified"].Should().Be(true);
        result.AdditionalClaims!["locale"].Should().Be("en_US");
    }

    [Fact]
    public void LinkedInMapper_MapsV2LocalizedNameClaims()
    {
        var mapper = new LinkedInMapper();
        var rawClaims = new Dictionary<string, object>
        {
            ["sub"] = "urn:li:person:xyz789",
            ["localizedFirstName"] = "John",
            ["localizedLastName"] = "Smith",
            ["emailAddress"] = "john.smith@example.com",
            ["profilePicture"] = "https://media.licdn.com/dms/image/profile.jpg",
            ["vanityName"] = "johnsmith"
        };

        MappedClaims result = mapper.MapClaims(rawClaims);

        result.Subject.Should().Be("urn:li:person:xyz789");
        result.Email.Should().Be("john.smith@example.com");
        result.Name.Should().Be("John Smith");
        result.AdditionalClaims.Should().NotBeNull();
        result.AdditionalClaims!["given_name"].Should().Be("John");
        result.AdditionalClaims!["family_name"].Should().Be("Smith");
        result.AdditionalClaims!["picture"].Should().Be("https://media.licdn.com/dms/image/profile.jpg");
        result.AdditionalClaims!["preferred_username"].Should().Be("johnsmith");
    }

    [Fact]
    public void LinkedInMapper_MapsLegacyFirstNameLastNameClaims()
    {
        var mapper = new LinkedInMapper();
        var rawClaims = new Dictionary<string, object>
        {
            ["sub"] = "urn:li:person:legacy001",
            ["firstName"] = "Alice",
            ["lastName"] = "Wonderland",
            ["email"] = "alice@example.com"
        };

        MappedClaims result = mapper.MapClaims(rawClaims);

        result.Subject.Should().Be("urn:li:person:legacy001");
        result.Email.Should().Be("alice@example.com");
        result.Name.Should().Be("Alice Wonderland");
        result.AdditionalClaims!["given_name"].Should().Be("Alice");
        result.AdditionalClaims!["family_name"].Should().Be("Wonderland");
    }

    [Fact]
    public void LinkedInMapper_VanityName_MapsToPreferredUsername()
    {
        var mapper = new LinkedInMapper();
        var rawClaims = new Dictionary<string, object>
        {
            ["sub"] = "urn:li:person:vanity01",
            ["given_name"] = "Bob",
            ["family_name"] = "Builder",
            ["email"] = "bob@example.com",
            ["vanityName"] = "bob-builder"
        };

        MappedClaims result = mapper.MapClaims(rawClaims);

        result.AdditionalClaims.Should().NotBeNull();
        result.AdditionalClaims!["preferred_username"].Should().Be("bob-builder");
    }

    [Fact]
    public void LinkedInMapper_MissingEmail_ReturnsNullEmail()
    {
        var mapper = new LinkedInMapper();
        var rawClaims = new Dictionary<string, object>
        {
            ["sub"] = "urn:li:person:noemail",
            ["given_name"] = "No",
            ["family_name"] = "Email"
        };

        MappedClaims result = mapper.MapClaims(rawClaims);

        result.Subject.Should().Be("urn:li:person:noemail");
        result.Email.Should().BeNull();
        result.Name.Should().Be("No Email");
    }

    [Fact]
    public void LinkedInMapper_EmptyClaims_ReturnsEmptySubjectAndNulls()
    {
        var mapper = new LinkedInMapper();
        var rawClaims = new Dictionary<string, object>();

        MappedClaims result = mapper.MapClaims(rawClaims);

        result.Subject.Should().BeEmpty();
        result.Email.Should().BeNull();
        result.Name.Should().BeNull();
        result.AdditionalClaims.Should().BeNull();
    }

    [Fact]
    public void LinkedInMapper_OidcPictureTakesPrecedenceOverProfilePicture()
    {
        var mapper = new LinkedInMapper();
        var rawClaims = new Dictionary<string, object>
        {
            ["sub"] = "urn:li:person:pic01",
            ["picture"] = "https://oidc-picture.example.com/photo.jpg",
            ["profilePicture"] = "https://v2-picture.example.com/photo.jpg"
        };

        MappedClaims result = mapper.MapClaims(rawClaims);

        // OIDC "picture" should take precedence over v2 "profilePicture"
        result.AdditionalClaims!["picture"].Should().Be("https://oidc-picture.example.com/photo.jpg");
    }

    [Fact]
    public void LinkedInMapper_ProviderName_IsLinkedIn()
    {
        var mapper = new LinkedInMapper();
        mapper.ProviderName.Should().Be("linkedin");
    }

    // ─────────────────────────────────────────────────────────────
    // Facebook — Graph API claims
    // ─────────────────────────────────────────────────────────────

    [Fact]
    public void FacebookMapper_MapsStandardGraphApiClaims_ToStandardClaims()
    {
        var mapper = new FacebookMapper();
        var rawClaims = new Dictionary<string, object>
        {
            ["id"] = "123456789",
            ["first_name"] = "Jane",
            ["last_name"] = "Doe",
            ["name"] = "Jane Doe",
            ["email"] = "jane.doe@example.com"
        };

        MappedClaims result = mapper.MapClaims(rawClaims);

        result.Subject.Should().Be("123456789");
        result.Email.Should().Be("jane.doe@example.com");
        result.Name.Should().Be("Jane Doe");
        result.AdditionalClaims.Should().NotBeNull();
        result.AdditionalClaims!["given_name"].Should().Be("Jane");
        result.AdditionalClaims!["family_name"].Should().Be("Doe");
    }

    [Fact]
    public void FacebookMapper_MapsPictureFromFlattenedUrl()
    {
        var mapper = new FacebookMapper();
        var rawClaims = new Dictionary<string, object>
        {
            ["id"] = "987654321",
            ["name"] = "Bob Smith",
            ["email"] = "bob@example.com",
            // Pre-flattened picture URL (adapter has already extracted picture.data.url)
            ["picture.data.url"] = "https://graph.facebook.com/picture/bob.jpg"
        };

        MappedClaims result = mapper.MapClaims(rawClaims);

        result.AdditionalClaims.Should().NotBeNull();
        result.AdditionalClaims!["picture"].Should().Be("https://graph.facebook.com/picture/bob.jpg");
    }

    [Fact]
    public void FacebookMapper_MapsPictureFromNestedObject()
    {
        var mapper = new FacebookMapper();
        var pictureData = new Dictionary<string, object>
        {
            ["url"] = "https://graph.facebook.com/picture/nested.jpg",
            ["is_silhouette"] = false
        };
        var pictureObject = new Dictionary<string, object>
        {
            ["data"] = pictureData
        };
        var rawClaims = new Dictionary<string, object>
        {
            ["id"] = "111222333",
            ["name"] = "Alice Test",
            ["email"] = "alice@example.com",
            ["picture"] = (object)pictureObject
        };

        MappedClaims result = mapper.MapClaims(rawClaims);

        result.AdditionalClaims.Should().NotBeNull();
        result.AdditionalClaims!["picture"].Should().Be("https://graph.facebook.com/picture/nested.jpg");
    }

    [Fact]
    public void FacebookMapper_ComposesNameFromFirstAndLastWhenNameMissing()
    {
        var mapper = new FacebookMapper();
        var rawClaims = new Dictionary<string, object>
        {
            ["id"] = "555666777",
            ["first_name"] = "Carol",
            ["last_name"] = "Jones",
            ["email"] = "carol@example.com"
            // "name" field not present
        };

        MappedClaims result = mapper.MapClaims(rawClaims);

        result.Name.Should().Be("Carol Jones");
    }

    [Fact]
    public void FacebookMapper_MissingEmail_ReturnsNullEmail()
    {
        var mapper = new FacebookMapper();
        var rawClaims = new Dictionary<string, object>
        {
            ["id"] = "888999000",
            ["first_name"] = "No",
            ["last_name"] = "Email",
            ["name"] = "No Email"
            // email permission not granted — field absent
        };

        MappedClaims result = mapper.MapClaims(rawClaims);

        result.Email.Should().BeNull();
        result.Subject.Should().Be("888999000");
        result.Name.Should().Be("No Email");
    }

    [Fact]
    public void FacebookMapper_MissingPicture_DoesNotAddPictureToAdditionalClaims()
    {
        var mapper = new FacebookMapper();
        var rawClaims = new Dictionary<string, object>
        {
            ["id"] = "nopicture01",
            ["name"] = "No Picture User",
            ["email"] = "nopic@example.com"
        };

        MappedClaims result = mapper.MapClaims(rawClaims);

        // FacebookMapper returns null for AdditionalClaims when no additional claims
        // (given_name, family_name, picture, link, locale) are present in the raw data.
        // A null dictionary and an empty dictionary both indicate absence of a "picture" claim.
        bool hasPicture = result.AdditionalClaims?.ContainsKey("picture") ?? false;
        hasPicture.Should().BeFalse();
    }

    [Fact]
    public void FacebookMapper_EmptyClaims_ReturnsEmptySubjectAndNulls()
    {
        var mapper = new FacebookMapper();
        var rawClaims = new Dictionary<string, object>();

        MappedClaims result = mapper.MapClaims(rawClaims);

        result.Subject.Should().BeEmpty();
        result.Email.Should().BeNull();
        result.Name.Should().BeNull();
        result.AdditionalClaims.Should().BeNull();
    }

    [Fact]
    public void FacebookMapper_FacebookLink_MapsToFacebookLink()
    {
        var mapper = new FacebookMapper();
        var rawClaims = new Dictionary<string, object>
        {
            ["id"] = "linkeduser01",
            ["name"] = "Link User",
            ["email"] = "link@example.com",
            ["link"] = "https://www.facebook.com/linkeduser01"
        };

        MappedClaims result = mapper.MapClaims(rawClaims);

        result.AdditionalClaims.Should().NotBeNull();
        result.AdditionalClaims!["facebook_link"].Should().Be("https://www.facebook.com/linkeduser01");
    }

    [Fact]
    public void FacebookMapper_Locale_CarriedToAdditionalClaims()
    {
        var mapper = new FacebookMapper();
        var rawClaims = new Dictionary<string, object>
        {
            ["id"] = "localeuser01",
            ["name"] = "Locale User",
            ["email"] = "locale@example.com",
            ["locale"] = "en_GB"
        };

        MappedClaims result = mapper.MapClaims(rawClaims);

        result.AdditionalClaims.Should().NotBeNull();
        result.AdditionalClaims!["locale"].Should().Be("en_GB");
    }

    [Fact]
    public void FacebookMapper_ProviderName_IsFacebook()
    {
        var mapper = new FacebookMapper();
        mapper.ProviderName.Should().Be("facebook");
    }

    // ─────────────────────────────────────────────────────────────
    // Scope / Provider Name Verification
    // ─────────────────────────────────────────────────────────────

    [Theory]
    [InlineData("linkedin")]
    [InlineData("facebook")]
    public void Mapper_ProviderName_MatchesExpectedValue(string providerName)
    {
        using IServiceScope scope = _factory.Services.CreateScope();
        IEnumerable<IClaimMapper> mappers = scope.ServiceProvider.GetRequiredService<IEnumerable<IClaimMapper>>();

        IClaimMapper? mapper = mappers.FirstOrDefault(m => m.ProviderName == providerName);
        mapper.Should().NotBeNull($"mapper for provider '{providerName}' should be registered");
    }

    [Fact]
    public void AllSocialMappers_HaveUniqueProviderNames()
    {
        using IServiceScope scope = _factory.Services.CreateScope();
        IEnumerable<IClaimMapper> mappers = scope.ServiceProvider.GetRequiredService<IEnumerable<IClaimMapper>>();

        IList<string> providerNames = mappers.Select(m => m.ProviderName).ToList();
        providerNames.Should().OnlyHaveUniqueItems("each provider name must be unique across all registered claim mappers");
    }
}
