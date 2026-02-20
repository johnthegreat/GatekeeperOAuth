using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

/// <summary>
/// EF Core entity configuration for <see cref="FeatureFlag"/>.
/// </summary>
public sealed class FeatureFlagConfiguration : IEntityTypeConfiguration<FeatureFlag>
{
    /// <inheritdoc />
    public void Configure(EntityTypeBuilder<FeatureFlag> builder)
    {
        builder.ToTable("feature_flags");

        builder.HasKey(f => f.Id);

        // Key is the primary lookup field — max 256 chars covers any reasonable dotted namespace.
        builder.Property(f => f.Key).HasMaxLength(256).IsRequired();

        builder.Property(f => f.IsEnabled).IsRequired();

        // TenantId is nullable: null = global flag, non-null = tenant-scoped override.
        builder.Property(f => f.TenantId);

        // RolloutPercentage is nullable: null = no rollout gating.
        builder.Property(f => f.RolloutPercentage);

        builder.Property(f => f.Description).HasMaxLength(1024);

        builder.Property(f => f.CreatedAt).IsRequired();
        builder.Property(f => f.UpdatedAt);

        // Unique index: (Key, TenantId) — one global record and optionally one per tenant.
        // A null TenantId is treated as a distinct value by PostgreSQL unique indexes,
        // which is the desired behaviour (one global + N tenant-scoped records per key).
        builder.HasIndex(f => new { f.Key, f.TenantId }).IsUnique();

        // Fast lookup by key alone (the most common read path).
        builder.HasIndex(f => f.Key);

        // Fast lookup of all flags for a tenant.
        builder.HasIndex(f => f.TenantId);
    }
}
