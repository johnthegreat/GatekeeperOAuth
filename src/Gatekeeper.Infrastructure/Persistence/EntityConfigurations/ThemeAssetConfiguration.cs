using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

public sealed class ThemeAssetConfiguration : IEntityTypeConfiguration<ThemeAsset>
{
    public void Configure(EntityTypeBuilder<ThemeAsset> builder)
    {
        builder.ToTable("theme_assets");

        builder.HasKey(a => a.Id);
        builder.Property(a => a.AssetType)
            .HasConversion<string>()
            .HasMaxLength(50)
            .IsRequired();
        builder.Property(a => a.FileName).HasMaxLength(500).IsRequired();
        builder.Property(a => a.ContentType).HasMaxLength(100).IsRequired();
        builder.Property(a => a.DataBase64).HasColumnType("text").IsRequired();

        builder.HasIndex(a => a.ThemeId);
    }
}
