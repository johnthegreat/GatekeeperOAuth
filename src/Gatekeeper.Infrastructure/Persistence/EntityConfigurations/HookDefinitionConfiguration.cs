using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

/// <summary>
/// EF Core entity configuration for <see cref="HookDefinition"/>.
/// </summary>
public sealed class HookDefinitionConfiguration : IEntityTypeConfiguration<HookDefinition>
{
    /// <inheritdoc />
    public void Configure(EntityTypeBuilder<HookDefinition> builder)
    {
        builder.ToTable("hook_definitions");

        builder.HasKey(h => h.Id);
        builder.Property(h => h.Name).HasMaxLength(256).IsRequired();
        builder.Property(h => h.EventType).HasConversion<string>().HasMaxLength(64).IsRequired();
        builder.Property(h => h.Url).HasMaxLength(2048).IsRequired();
        builder.Property(h => h.SecretHash).HasMaxLength(512);
        builder.Property(h => h.TimeoutSeconds).HasDefaultValue(10);
        builder.Property(h => h.MaxRetries).HasDefaultValue(3);

        // Secret is not persisted — used only for API response at creation time
        builder.Ignore(h => h.Secret);

        builder.HasIndex(h => h.EventType);
        builder.HasIndex(h => h.IsActive);
        builder.HasIndex(h => h.TenantId);
    }
}
