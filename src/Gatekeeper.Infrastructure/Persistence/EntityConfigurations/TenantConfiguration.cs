using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

public sealed class TenantConfiguration : IEntityTypeConfiguration<Tenant>
{
    public void Configure(EntityTypeBuilder<Tenant> builder)
    {
        builder.ToTable("tenants");

        builder.HasKey(t => t.Id);
        builder.Property(t => t.Name).HasMaxLength(256).IsRequired();
        builder.Property(t => t.Slug).HasMaxLength(128).IsRequired();
        builder.Property(t => t.SchemaName).HasMaxLength(63).IsRequired();
        builder.Property(t => t.Settings).HasColumnType("jsonb");

        builder.HasIndex(t => t.Slug).IsUnique();
        builder.HasIndex(t => t.SchemaName).IsUnique();
    }
}
