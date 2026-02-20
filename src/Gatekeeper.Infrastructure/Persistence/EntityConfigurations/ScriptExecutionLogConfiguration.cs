using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

/// <summary>
/// EF Core entity configuration for <see cref="ScriptExecutionLog"/>.
/// </summary>
public sealed class ScriptExecutionLogConfiguration : IEntityTypeConfiguration<ScriptExecutionLog>
{
    /// <inheritdoc />
    public void Configure(EntityTypeBuilder<ScriptExecutionLog> builder)
    {
        builder.ToTable("script_execution_logs");

        builder.HasKey(e => e.Id);

        builder.Property(e => e.ErrorMessage).HasMaxLength(4000);
        builder.Property(e => e.InputHash).HasMaxLength(64);
        builder.Property(e => e.OutputHash).HasMaxLength(64);

        builder.HasIndex(e => e.ScriptId);
        builder.HasIndex(e => e.TenantId);
        builder.HasIndex(e => e.StartedAt);

        builder.HasOne(e => e.Script)
            .WithMany()
            .HasForeignKey(e => e.ScriptId)
            .OnDelete(DeleteBehavior.Cascade);
    }
}
