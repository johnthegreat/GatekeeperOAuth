using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

/// <summary>
/// EF Core entity configuration for <see cref="FlowNode"/>.
/// </summary>
public sealed class FlowNodeConfiguration : IEntityTypeConfiguration<FlowNode>
{
    /// <inheritdoc />
    public void Configure(EntityTypeBuilder<FlowNode> builder)
    {
        builder.ToTable("flow_nodes");

        builder.HasKey(n => n.Id);

        builder.Property(n => n.FlowId).IsRequired();
        builder.Property(n => n.NodeType).IsRequired()
            .HasConversion<string>().HasMaxLength(32);
        builder.Property(n => n.Label).HasMaxLength(256).IsRequired();
        builder.Property(n => n.PositionX).IsRequired();
        builder.Property(n => n.PositionY).IsRequired();
        builder.Property(n => n.StepType).HasMaxLength(128);
        builder.Property(n => n.ConfigJson);
        builder.Property(n => n.ExpressionLanguage)
            .HasConversion<string>().HasMaxLength(32);
        builder.Property(n => n.Expression).HasMaxLength(4096);

        builder.HasOne(n => n.Flow)
            .WithMany()
            .HasForeignKey(n => n.FlowId)
            .OnDelete(DeleteBehavior.Cascade);

        builder.HasIndex(n => n.FlowId);
    }
}
