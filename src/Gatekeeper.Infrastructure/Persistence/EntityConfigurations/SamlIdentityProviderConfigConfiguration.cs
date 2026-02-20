using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

/// <summary>
/// EF Core entity configuration for <see cref="SamlIdentityProviderConfig"/>.
/// </summary>
public sealed class SamlIdentityProviderConfigConfiguration : IEntityTypeConfiguration<SamlIdentityProviderConfig>
{
    /// <inheritdoc />
    public void Configure(EntityTypeBuilder<SamlIdentityProviderConfig> builder)
    {
        builder.ToTable("saml_idp_configs");

        builder.HasKey(x => x.Id);

        builder.Property(x => x.TenantId).IsRequired();
        builder.Property(x => x.IdentityProviderId).IsRequired();
        builder.Property(x => x.EntityId).HasMaxLength(1024).IsRequired();
        builder.Property(x => x.SingleSignOnServiceUrl).HasMaxLength(2048).IsRequired();
        builder.Property(x => x.SingleLogoutServiceUrl).HasMaxLength(2048);
        builder.Property(x => x.SigningCertificatePem).HasColumnType("text").IsRequired();
        builder.Property(x => x.SamlBinding).HasConversion<string>().HasMaxLength(32).IsRequired();
        builder.Property(x => x.WantAuthnRequestsSigned).IsRequired();
        builder.Property(x => x.AttributeMappingsJson).HasColumnType("jsonb");
        builder.Property(x => x.MetadataUrl).HasMaxLength(2048);
        builder.Property(x => x.MetadataXml).HasColumnType("text");
        builder.Property(x => x.IsActive).IsRequired();
        builder.Property(x => x.CreatedAt).IsRequired();
        builder.Property(x => x.UpdatedAt).IsRequired();

        // Fast lookup of all SAML IdP configs for a given tenant.
        builder.HasIndex(x => x.TenantId);

        // Fast lookup by parent IdentityProvider record.
        builder.HasIndex(x => x.IdentityProviderId);

        // Foreign key relationship to the parent IdentityProvider.
        builder.HasOne(x => x.IdentityProvider)
               .WithMany()
               .HasForeignKey(x => x.IdentityProviderId)
               .OnDelete(DeleteBehavior.Restrict);
    }
}
