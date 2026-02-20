using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

/// <summary>
/// EF Core configuration for <see cref="DataResidencyPolicy"/>.
/// </summary>
public sealed class DataResidencyPolicyConfiguration : IEntityTypeConfiguration<DataResidencyPolicy>
{
    public void Configure(EntityTypeBuilder<DataResidencyPolicy> builder)
    {
        builder.ToTable("data_residency_policies");
        builder.HasKey(e => e.Id);
        builder.Property(e => e.PrimaryRegion).HasConversion<string>().HasMaxLength(50).IsRequired();
        builder.Property(e => e.AllowedRegions).HasMaxLength(500);
        builder.Property(e => e.BlockedRegions).HasMaxLength(500);
        builder.HasIndex(e => e.TenantId).IsUnique();
    }
}
