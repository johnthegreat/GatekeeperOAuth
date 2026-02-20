using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

public sealed class ThemeConfiguration : IEntityTypeConfiguration<Theme>
{
    public void Configure(EntityTypeBuilder<Theme> builder)
    {
        builder.ToTable("themes");

        builder.HasKey(t => t.Id);
        builder.Property(t => t.Name).HasMaxLength(200).IsRequired();
        builder.Property(t => t.PrimaryColor).HasMaxLength(20);
        builder.Property(t => t.SecondaryColor).HasMaxLength(20);
        builder.Property(t => t.AccentColor).HasMaxLength(20);
        builder.Property(t => t.BackgroundColor).HasMaxLength(20);
        builder.Property(t => t.TextColor).HasMaxLength(20);
        builder.Property(t => t.ErrorColor).HasMaxLength(20);
        builder.Property(t => t.FontFamily).HasMaxLength(200);
        builder.Property(t => t.LogoUrl).HasMaxLength(2000);
        builder.Property(t => t.FaviconUrl).HasMaxLength(2000);
        builder.Property(t => t.CustomCss).HasColumnType("text");
        builder.Property(t => t.SettingsJson).HasColumnType("jsonb").HasDefaultValue("{}");

        builder.HasIndex(t => t.TenantId);
        builder.HasIndex(t => new { t.TenantId, t.IsDefault });

        builder.HasMany(t => t.Assets)
            .WithOne(a => a.Theme)
            .HasForeignKey(a => a.ThemeId)
            .OnDelete(DeleteBehavior.Cascade);
    }
}
