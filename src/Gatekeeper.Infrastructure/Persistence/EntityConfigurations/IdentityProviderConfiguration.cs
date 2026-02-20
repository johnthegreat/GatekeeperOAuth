using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

public sealed class IdentityProviderConfiguration : IEntityTypeConfiguration<IdentityProvider>
{
    public void Configure(EntityTypeBuilder<IdentityProvider> builder)
    {
        builder.ToTable("identity_providers");

        builder.HasKey(ip => ip.Id);
        builder.Property(ip => ip.Name).HasMaxLength(256).IsRequired();
        builder.Property(ip => ip.DisplayName).HasMaxLength(256).IsRequired();
        builder.Property(ip => ip.ProviderType).HasConversion<string>().HasMaxLength(32);
        builder.Property(ip => ip.Configuration).HasColumnType("jsonb").IsRequired();
        builder.Property(ip => ip.ClaimMappings).HasColumnType("jsonb");

        builder.HasIndex(ip => new { ip.TenantId, ip.Name }).IsUnique();

        builder.HasOne(ip => ip.Tenant).WithMany().HasForeignKey(ip => ip.TenantId).OnDelete(DeleteBehavior.Restrict);
    }
}
