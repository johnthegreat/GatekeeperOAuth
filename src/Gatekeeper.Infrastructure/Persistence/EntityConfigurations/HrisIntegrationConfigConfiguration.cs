using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

/// <summary>
/// EF Core configuration for <see cref="HrisIntegrationConfig"/>.
/// </summary>
public sealed class HrisIntegrationConfigConfiguration : IEntityTypeConfiguration<HrisIntegrationConfig>
{
    public void Configure(EntityTypeBuilder<HrisIntegrationConfig> builder)
    {
        builder.ToTable("hris_integration_configs");
        builder.HasKey(c => c.Id);
        builder.Property(c => c.Name).HasMaxLength(256).IsRequired();
        builder.Property(c => c.ApiBaseUrl).HasMaxLength(1024).IsRequired();
        builder.Property(c => c.ApiKey).HasMaxLength(1024).IsRequired();
        builder.Property(c => c.Subdomain).HasMaxLength(256);
        builder.Property(c => c.AttributeMapping).HasColumnType("text");
        builder.Property(c => c.LastSyncStatus).HasMaxLength(64);
        builder.HasIndex(c => new { c.TenantId, c.Name }).IsUnique();
    }
}
