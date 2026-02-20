using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

/// <summary>
/// EF Core configuration for <see cref="CustomForm"/>.
/// </summary>
public sealed class CustomFormConfiguration : IEntityTypeConfiguration<CustomForm>
{
    public void Configure(EntityTypeBuilder<CustomForm> builder)
    {
        builder.ToTable("custom_forms");

        builder.HasKey(f => f.Id);

        builder.Property(f => f.TenantId).IsRequired();
        builder.Property(f => f.Name).HasMaxLength(256).IsRequired();
        builder.Property(f => f.Description).HasMaxLength(1024);
        builder.Property(f => f.FormType).IsRequired()
            .HasConversion<string>().HasMaxLength(32);
        builder.Property(f => f.FieldsJson).IsRequired().HasColumnType("jsonb");
        builder.Property(f => f.ValidationRulesJson).IsRequired().HasColumnType("jsonb");
        builder.Property(f => f.IsActive).IsRequired();
        builder.Property(f => f.CreatedAt).IsRequired();
        builder.Property(f => f.UpdatedAt).IsRequired();

        builder.HasIndex(f => f.TenantId);
        builder.HasIndex(f => new { f.TenantId, f.FormType });
    }
}
