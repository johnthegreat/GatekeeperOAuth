using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

/// <summary>
/// EF Core configuration for <see cref="ThreatIntelEntry"/>.
/// </summary>
public sealed class ThreatIntelEntryConfiguration : IEntityTypeConfiguration<ThreatIntelEntry>
{
    public void Configure(EntityTypeBuilder<ThreatIntelEntry> builder)
    {
        builder.ToTable("threat_intel_entries");
        builder.HasKey(e => e.Id);
        builder.Property(e => e.IndicatorType).HasMaxLength(50).IsRequired();
        builder.Property(e => e.IndicatorValue).HasMaxLength(500).IsRequired();
        builder.Property(e => e.Source).HasMaxLength(100).IsRequired();
        builder.Property(e => e.Category).HasMaxLength(100);
        builder.HasIndex(e => new { e.TenantId, e.IndicatorType, e.IndicatorValue }).IsUnique();
        builder.HasIndex(e => new { e.TenantId, e.IsBlocked });
        builder.HasIndex(e => e.ExpiresAt);
    }
}
