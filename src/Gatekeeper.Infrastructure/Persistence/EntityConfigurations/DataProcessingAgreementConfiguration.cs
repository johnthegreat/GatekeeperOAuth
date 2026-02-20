using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

/// <summary>
/// EF Core entity configuration for <see cref="DataProcessingAgreement"/>.
/// </summary>
public sealed class DataProcessingAgreementConfiguration : IEntityTypeConfiguration<DataProcessingAgreement>
{
    public void Configure(EntityTypeBuilder<DataProcessingAgreement> builder)
    {
        builder.ToTable("data_processing_agreements");

        builder.HasKey(d => d.Id);
        builder.Property(d => d.Title).HasMaxLength(512).IsRequired();
        builder.Property(d => d.Version).HasMaxLength(64).IsRequired();

        builder.HasIndex(d => d.TenantId);
        builder.HasIndex(d => new { d.TenantId, d.Version }).IsUnique();
        builder.HasIndex(d => d.IsActive);
    }
}
