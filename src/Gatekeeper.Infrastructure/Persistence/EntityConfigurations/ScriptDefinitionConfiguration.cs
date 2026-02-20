using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

/// <summary>
/// EF Core entity configuration for <see cref="ScriptDefinition"/>.
/// </summary>
public sealed class ScriptDefinitionConfiguration : IEntityTypeConfiguration<ScriptDefinition>
{
    /// <inheritdoc />
    public void Configure(EntityTypeBuilder<ScriptDefinition> builder)
    {
        builder.ToTable("script_definitions");

        builder.HasKey(e => e.Id);

        builder.Property(e => e.Name).HasMaxLength(256).IsRequired();
        builder.Property(e => e.Description).HasMaxLength(2000);
        builder.Property(e => e.SourceCode).IsRequired();
        builder.Property(e => e.Language)
            .HasConversion(
                v => v.ToString(),
                v => Enum.Parse<ExpressionLanguage>(v))
            .HasMaxLength(50)
            .IsRequired();
        builder.Property(e => e.ApprovalStatus)
            .HasConversion(
                v => v.ToString(),
                v => Enum.Parse<ScriptApprovalStatus>(v))
            .HasMaxLength(50)
            .IsRequired();
        builder.Property(e => e.AllowedModulesJson)
            .HasColumnType("jsonb")
            .HasDefaultValue("[]");

        builder.HasIndex(e => e.TenantId);
        builder.HasIndex(e => new { e.TenantId, e.Name }).IsUnique();
    }
}
