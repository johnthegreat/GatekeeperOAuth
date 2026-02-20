using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

/// <summary>
/// EF Core entity configuration for <see cref="PhiAccessPolicy"/>.
/// </summary>
public sealed class PhiAccessPolicyConfiguration : IEntityTypeConfiguration<PhiAccessPolicy>
{
    public void Configure(EntityTypeBuilder<PhiAccessPolicy> builder)
    {
        builder.ToTable("phi_access_policies");

        builder.HasKey(p => p.Id);
        builder.Property(p => p.Name).HasMaxLength(256).IsRequired();
        builder.Property(p => p.AllowedPurpose).HasMaxLength(128).IsRequired();
        builder.Property(p => p.AllowedRoles).HasMaxLength(1024);
        builder.Property(p => p.ResourcePattern).HasMaxLength(1024);

        builder.HasIndex(p => p.TenantId);
        builder.HasIndex(p => new { p.TenantId, p.AllowedPurpose });
        builder.HasIndex(p => p.IsActive);
    }
}
