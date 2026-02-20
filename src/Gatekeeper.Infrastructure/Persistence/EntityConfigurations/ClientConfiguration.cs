using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

public sealed class ClientConfiguration : IEntityTypeConfiguration<Client>
{
    public void Configure(EntityTypeBuilder<Client> builder)
    {
        builder.ToTable("clients");

        builder.HasKey(c => c.Id);
        builder.Property(c => c.ClientId).HasMaxLength(256).IsRequired();
        builder.Property(c => c.ClientName).HasMaxLength(256).IsRequired();
        builder.Property(c => c.ClientType).HasConversion<string>().HasMaxLength(32);
        builder.Property(c => c.AccessTokenFormat).HasConversion<string>().HasMaxLength(32);
        builder.Property(c => c.AllowedGrantTypes).HasMaxLength(1024).IsRequired();
        builder.Property(c => c.AllowedClientAssertionTypes).HasMaxLength(1024);
        builder.Property(c => c.Jwks).HasColumnType("text"); // JSON Web Key Set
        builder.Property(c => c.Description).HasMaxLength(2048);
        builder.Property(c => c.ClientUri).HasMaxLength(2048);
        builder.Property(c => c.LogoUri).HasMaxLength(2048);
        builder.Property(c => c.BackChannelLogoutUri).HasMaxLength(2048);
        builder.Property(c => c.FrontChannelLogoutUri).HasMaxLength(2048);
        builder.Property(c => c.SubjectType).HasConversion<string>().HasMaxLength(32);
        builder.Property(c => c.SectorIdentifierUri).HasMaxLength(2048);

        // DCR metadata fields (RFC 7591)
        builder.Property(c => c.TokenEndpointAuthMethod).HasMaxLength(64);
        builder.Property(c => c.Contacts).HasMaxLength(2048);
        builder.Property(c => c.TosUri).HasMaxLength(2048);
        builder.Property(c => c.PolicyUri).HasMaxLength(2048);
        builder.Property(c => c.JwksUri).HasMaxLength(2048);
        builder.Property(c => c.SoftwareId).HasMaxLength(256);
        builder.Property(c => c.SoftwareVersion).HasMaxLength(256);
        builder.Property(c => c.ApplicationType).HasMaxLength(32);
        builder.Property(c => c.RegistrationAccessTokenHash).HasMaxLength(128);
        builder.Property(c => c.FapiProfile).HasConversion<string>().HasMaxLength(32).HasDefaultValue(FapiProfile.None);

        builder.HasIndex(c => new { c.TenantId, c.ClientId }).IsUnique();
        builder.HasIndex(c => c.TenantId);

        builder.HasOne(c => c.Tenant).WithMany().HasForeignKey(c => c.TenantId).OnDelete(DeleteBehavior.Restrict);
    }
}
