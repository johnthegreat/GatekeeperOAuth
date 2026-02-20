using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

/// <summary>
/// EF Core entity configuration for <see cref="HookExecution"/>.
/// </summary>
public sealed class HookExecutionConfiguration : IEntityTypeConfiguration<HookExecution>
{
    /// <inheritdoc />
    public void Configure(EntityTypeBuilder<HookExecution> builder)
    {
        builder.ToTable("hook_executions");

        builder.HasKey(e => e.Id);
        builder.Property(e => e.EventType).HasConversion<string>().HasMaxLength(64);
        builder.Property(e => e.PayloadJson).HasColumnType("text").IsRequired();
        builder.Property(e => e.ResponseBody).HasMaxLength(8192);
        builder.Property(e => e.ErrorMessage).HasMaxLength(2048);

        builder.HasIndex(e => e.HookDefinitionId);
        builder.HasIndex(e => e.ExecutedAt);
        builder.HasIndex(e => e.Success);

        builder.HasOne(e => e.HookDefinition)
            .WithMany(h => h.Executions)
            .HasForeignKey(e => e.HookDefinitionId)
            .OnDelete(DeleteBehavior.Cascade);
    }
}
