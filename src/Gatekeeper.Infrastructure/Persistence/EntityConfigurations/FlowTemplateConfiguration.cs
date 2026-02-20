using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

/// <summary>
/// EF Core entity configuration for <see cref="FlowTemplate"/>.
/// </summary>
public sealed class FlowTemplateConfiguration : IEntityTypeConfiguration<FlowTemplate>
{
    /// <inheritdoc />
    public void Configure(EntityTypeBuilder<FlowTemplate> builder)
    {
        builder.ToTable("flow_templates");

        builder.HasKey(t => t.Id);

        builder.Property(t => t.TenantId);
        builder.Property(t => t.Name).HasMaxLength(256).IsRequired();
        builder.Property(t => t.Description).HasMaxLength(1024);
        builder.Property(t => t.Category).HasMaxLength(128);
        builder.Property(t => t.GraphJson);
        builder.Property(t => t.StepsJson).IsRequired();
        builder.Property(t => t.IsBuiltIn).IsRequired();
        builder.Property(t => t.CreatedAt).IsRequired();

        builder.HasIndex(t => t.TenantId);
        builder.HasIndex(t => t.IsBuiltIn);
    }
}
