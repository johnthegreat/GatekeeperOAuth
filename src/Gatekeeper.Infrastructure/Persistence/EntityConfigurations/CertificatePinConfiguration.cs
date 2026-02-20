using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

/// <summary>
/// EF Core entity configuration for <see cref="CertificatePin"/>.
/// </summary>
public sealed class CertificatePinConfiguration : IEntityTypeConfiguration<CertificatePin>
{
    /// <inheritdoc />
    public void Configure(EntityTypeBuilder<CertificatePin> builder)
    {
        builder.ToTable("certificate_pins");

        builder.HasKey(cp => cp.Id);

        builder.Property(cp => cp.TenantId).IsRequired();
        builder.Property(cp => cp.ClientId);
        builder.Property(cp => cp.SubjectDn).HasMaxLength(1024);
        builder.Property(cp => cp.Thumbprint).HasMaxLength(128).IsRequired();
        builder.Property(cp => cp.PinType).HasMaxLength(32).IsRequired();
        builder.Property(cp => cp.IsActive).IsRequired();
        builder.Property(cp => cp.CreatedAt).IsRequired();

        // Fast lookup of pins for a specific thumbprint within a tenant.
        builder.HasIndex(cp => new { cp.Thumbprint, cp.TenantId });

        // Fast lookup of all pins registered for a given OAuth client.
        builder.HasIndex(cp => cp.ClientId);
    }
}
