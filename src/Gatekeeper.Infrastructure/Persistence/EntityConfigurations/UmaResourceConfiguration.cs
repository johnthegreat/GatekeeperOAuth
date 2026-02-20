using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

public sealed class UmaResourceConfiguration : IEntityTypeConfiguration<UmaResource>
{
    public void Configure(EntityTypeBuilder<UmaResource> builder)
    {
        builder.ToTable("uma_resources");
        builder.HasKey(r => r.Id);
        builder.Property(r => r.TenantId).IsRequired();
        builder.Property(r => r.ResourceServerId).IsRequired();
        builder.Property(r => r.OwnerId).IsRequired();
        builder.Property(r => r.Name).HasMaxLength(256).IsRequired();
        builder.Property(r => r.Type).HasMaxLength(512);
        builder.Property(r => r.IconUri).HasMaxLength(2048);
        builder.Property(r => r.Description).HasMaxLength(1024);
        builder.Property(r => r.Scopes).HasMaxLength(2048).IsRequired();
        builder.Property(r => r.CreatedAt).IsRequired();
        builder.Property(r => r.UpdatedAt).IsRequired();

        builder.HasIndex(r => new { r.TenantId, r.ResourceServerId });
        builder.HasIndex(r => new { r.TenantId, r.OwnerId });

        builder.HasMany(r => r.Policies)
            .WithOne(p => p.Resource)
            .HasForeignKey(p => p.ResourceId)
            .OnDelete(DeleteBehavior.Cascade);
    }
}
