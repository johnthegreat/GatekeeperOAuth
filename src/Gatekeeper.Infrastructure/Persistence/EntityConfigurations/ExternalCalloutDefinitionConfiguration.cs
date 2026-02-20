using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

/// <summary>
/// EF Core entity configuration for <see cref="ExternalCalloutDefinition"/>.
/// </summary>
public sealed class ExternalCalloutDefinitionConfiguration : IEntityTypeConfiguration<ExternalCalloutDefinition>
{
    /// <inheritdoc />
    public void Configure(EntityTypeBuilder<ExternalCalloutDefinition> builder)
    {
        builder.ToTable("external_callout_definitions");

        builder.HasKey(c => c.Id);
        builder.Property(c => c.Name).HasMaxLength(256).IsRequired();
        builder.Property(c => c.Url).HasMaxLength(2048).IsRequired();
        builder.Property(c => c.TriggerPoint).HasMaxLength(64).IsRequired();
        builder.Property(c => c.TimeoutMs).HasDefaultValue(5000);
        builder.Property(c => c.MaxRetries).HasDefaultValue(1);
        builder.Property(c => c.CustomHeadersJson).HasColumnType("text");

        builder.HasIndex(c => c.TenantId);
        builder.HasIndex(c => c.TriggerPoint);
        builder.HasIndex(c => c.IsActive);
    }
}
