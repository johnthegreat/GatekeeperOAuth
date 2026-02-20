using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

public sealed class AuditEventConfiguration : IEntityTypeConfiguration<AuditEvent>
{
    public void Configure(EntityTypeBuilder<AuditEvent> builder)
    {
        builder.ToTable("audit_events");

        builder.HasKey(ae => ae.Id);
        builder.Property(ae => ae.EventType).HasConversion<string>().HasMaxLength(64);
        builder.Property(ae => ae.ActorType).HasConversion<string>().HasMaxLength(32);
        builder.Property(ae => ae.ActorId).HasMaxLength(256);
        builder.Property(ae => ae.TargetType).HasMaxLength(128);
        builder.Property(ae => ae.TargetId).HasMaxLength(256);
        builder.Property(ae => ae.IpAddress).HasMaxLength(45);
        builder.Property(ae => ae.UserAgent).HasMaxLength(1024);
        builder.Property(ae => ae.CorrelationId).HasMaxLength(64);
        builder.Property(ae => ae.Details).HasColumnType("jsonb");

        builder.HasIndex(ae => ae.TenantId);
        builder.HasIndex(ae => ae.EventType);
        builder.HasIndex(ae => ae.CreatedAt);
        builder.HasIndex(ae => ae.CorrelationId);
    }
}
