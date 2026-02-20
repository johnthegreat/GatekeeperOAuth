using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

/// <summary>
/// EF Core configuration for <see cref="ReplicationEvent"/>.
/// </summary>
public sealed class ReplicationEventConfiguration : IEntityTypeConfiguration<ReplicationEvent>
{
    public void Configure(EntityTypeBuilder<ReplicationEvent> builder)
    {
        builder.ToTable("replication_events");
        builder.HasKey(e => e.Id);
        builder.Property(e => e.EntityType).HasMaxLength(100).IsRequired();
        builder.Property(e => e.EntityId).HasMaxLength(100).IsRequired();
        builder.Property(e => e.ChangeType).HasMaxLength(50).IsRequired();
        builder.Property(e => e.SourceRegion).HasMaxLength(100).IsRequired();
        builder.Property(e => e.Payload).IsRequired();
        builder.HasIndex(e => new { e.TenantId, e.Timestamp });
        builder.HasIndex(e => new { e.TenantId, e.IsApplied });
        builder.HasIndex(e => new { e.EntityType, e.EntityId, e.Version });
    }
}
