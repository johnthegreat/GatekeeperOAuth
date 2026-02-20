using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

public sealed class UmaPolicyConfiguration : IEntityTypeConfiguration<UmaPolicy>
{
    public void Configure(EntityTypeBuilder<UmaPolicy> builder)
    {
        builder.ToTable("uma_policies");
        builder.HasKey(p => p.Id);
        builder.Property(p => p.TenantId).IsRequired();
        builder.Property(p => p.ResourceId).IsRequired();
        builder.Property(p => p.Name).HasMaxLength(256).IsRequired();
        builder.Property(p => p.Scopes).HasMaxLength(2048).IsRequired();
        builder.Property(p => p.ClaimantConditionsJson).HasMaxLength(4096);
        builder.Property(p => p.CreatedAt).IsRequired();
        builder.Property(p => p.UpdatedAt).IsRequired();

        builder.HasIndex(p => new { p.TenantId, p.ResourceId });
    }
}
