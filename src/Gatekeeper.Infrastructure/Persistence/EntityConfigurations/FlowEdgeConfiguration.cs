using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

/// <summary>
/// EF Core entity configuration for <see cref="FlowEdge"/>.
/// </summary>
public sealed class FlowEdgeConfiguration : IEntityTypeConfiguration<FlowEdge>
{
    /// <inheritdoc />
    public void Configure(EntityTypeBuilder<FlowEdge> builder)
    {
        builder.ToTable("flow_edges");

        builder.HasKey(e => e.Id);

        builder.Property(e => e.FlowId).IsRequired();
        builder.Property(e => e.SourceNodeId).IsRequired();
        builder.Property(e => e.TargetNodeId).IsRequired();
        builder.Property(e => e.Label).HasMaxLength(256);
        builder.Property(e => e.Condition).HasMaxLength(4096);
        builder.Property(e => e.IsDefault).IsRequired();

        builder.HasOne(e => e.Flow)
            .WithMany()
            .HasForeignKey(e => e.FlowId)
            .OnDelete(DeleteBehavior.Cascade);

        builder.HasOne(e => e.SourceNode)
            .WithMany(n => n.OutgoingEdges)
            .HasForeignKey(e => e.SourceNodeId)
            .OnDelete(DeleteBehavior.Restrict);

        builder.HasOne(e => e.TargetNode)
            .WithMany(n => n.IncomingEdges)
            .HasForeignKey(e => e.TargetNodeId)
            .OnDelete(DeleteBehavior.Restrict);

        builder.HasIndex(e => e.FlowId);
        builder.HasIndex(e => new { e.SourceNodeId, e.TargetNodeId }).IsUnique();
    }
}
