using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

/// <summary>
/// EF Core entity configuration for <see cref="SamlServiceProviderConfig"/>.
/// </summary>
public sealed class SamlServiceProviderConfigConfiguration : IEntityTypeConfiguration<SamlServiceProviderConfig>
{
    /// <inheritdoc />
    public void Configure(EntityTypeBuilder<SamlServiceProviderConfig> builder)
    {
        builder.ToTable("saml_sp_configs");

        builder.HasKey(x => x.Id);

        builder.Property(x => x.TenantId).IsRequired();
        builder.Property(x => x.EntityId).HasMaxLength(1024).IsRequired();
        builder.Property(x => x.AssertionConsumerServiceUrl).HasMaxLength(2048).IsRequired();
        builder.Property(x => x.SingleLogoutServiceUrl).HasMaxLength(2048);
        builder.Property(x => x.SigningCertificateThumbprint).HasMaxLength(128);
        builder.Property(x => x.WantAssertionsSigned).IsRequired();
        builder.Property(x => x.WantResponseSigned).IsRequired();
        builder.Property(x => x.NameIdFormat).HasConversion<string>().HasMaxLength(64).IsRequired();
        builder.Property(x => x.IsActive).IsRequired();
        builder.Property(x => x.CreatedAt).IsRequired();
        builder.Property(x => x.UpdatedAt).IsRequired();

        // Fast lookup of all SP configs for a given tenant.
        builder.HasIndex(x => x.TenantId);

        // Entity IDs must be unique within a tenant.
        builder.HasIndex(x => new { x.TenantId, x.EntityId }).IsUnique();
    }
}
