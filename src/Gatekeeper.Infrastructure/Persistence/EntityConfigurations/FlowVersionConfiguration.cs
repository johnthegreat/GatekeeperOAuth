using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

/// <summary>
/// EF Core entity configuration for <see cref="FlowVersion"/>.
/// </summary>
public sealed class FlowVersionConfiguration : IEntityTypeConfiguration<FlowVersion>
{
    /// <inheritdoc />
    public void Configure(EntityTypeBuilder<FlowVersion> builder)
    {
        builder.ToTable("flow_versions");

        builder.HasKey(v => v.Id);

        builder.Property(v => v.FlowId).IsRequired();
        builder.Property(v => v.VersionNumber).IsRequired();
        builder.Property(v => v.StepsJsonSnapshot).IsRequired();
        builder.Property(v => v.GraphSnapshot);
        builder.Property(v => v.CreatedAt).IsRequired();
        builder.Property(v => v.CreatedBy).HasMaxLength(256);
        builder.Property(v => v.ChangeDescription).HasMaxLength(1024);

        builder.HasOne(v => v.Flow)
            .WithMany()
            .HasForeignKey(v => v.FlowId)
            .OnDelete(DeleteBehavior.Cascade);

        builder.HasIndex(v => new { v.FlowId, v.VersionNumber }).IsUnique();
        builder.HasIndex(v => v.FlowId);
    }
}
