using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

/// <summary>
/// EF Core entity configuration for <see cref="BusinessAssociateAgreement"/>.
/// </summary>
public sealed class BusinessAssociateAgreementConfiguration : IEntityTypeConfiguration<BusinessAssociateAgreement>
{
    public void Configure(EntityTypeBuilder<BusinessAssociateAgreement> builder)
    {
        builder.ToTable("business_associate_agreements");

        builder.HasKey(b => b.Id);
        builder.Property(b => b.CounterpartyName).HasMaxLength(512).IsRequired();
        builder.Property(b => b.Status).HasMaxLength(64).IsRequired();
        builder.Property(b => b.DocumentUrl).HasMaxLength(2048);

        builder.HasIndex(b => b.TenantId);
        builder.HasIndex(b => new { b.TenantId, b.CounterpartyName });
        builder.HasIndex(b => b.Status);
    }
}
