using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

/// <summary>
/// EF Core entity configuration for <see cref="DpaAcceptance"/>.
/// </summary>
public sealed class DpaAcceptanceConfiguration : IEntityTypeConfiguration<DpaAcceptance>
{
    public void Configure(EntityTypeBuilder<DpaAcceptance> builder)
    {
        builder.ToTable("dpa_acceptances");

        builder.HasKey(a => a.Id);
        builder.Property(a => a.IpAddress).HasMaxLength(45);

        builder.HasIndex(a => new { a.UserId, a.DataProcessingAgreementId }).IsUnique();
        builder.HasIndex(a => a.DataProcessingAgreementId);

        builder.HasOne(a => a.User)
               .WithMany()
               .HasForeignKey(a => a.UserId)
               .OnDelete(DeleteBehavior.Cascade);

        builder.HasOne(a => a.DataProcessingAgreement)
               .WithMany(d => d.Acceptances)
               .HasForeignKey(a => a.DataProcessingAgreementId)
               .OnDelete(DeleteBehavior.Cascade);
    }
}
