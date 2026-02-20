using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

/// <summary>
/// EF Core entity configuration for <see cref="Permission"/>.
/// </summary>
public sealed class PermissionConfiguration : IEntityTypeConfiguration<Permission>
{
    /// <inheritdoc />
    public void Configure(EntityTypeBuilder<Permission> builder)
    {
        builder.ToTable("permissions");

        builder.HasKey(p => p.Id);

        builder.Property(p => p.Name).HasMaxLength(256).IsRequired();
        builder.Property(p => p.Description).HasMaxLength(2048);
        builder.Property(p => p.Resource).HasMaxLength(256).IsRequired();
        builder.Property(p => p.Action).HasMaxLength(256).IsRequired();
        builder.Property(p => p.CreatedAt).IsRequired();

        // Unique name per tenant.
        builder.HasIndex(p => new { p.TenantId, p.Name }).IsUnique();

        // Fast lookup by resource + action within a tenant.
        builder.HasIndex(p => new { p.TenantId, p.Resource, p.Action });
    }
}
