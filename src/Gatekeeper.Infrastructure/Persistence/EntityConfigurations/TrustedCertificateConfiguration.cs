using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

/// <summary>
/// EF Core entity configuration for <see cref="TrustedCertificate"/>.
/// </summary>
public sealed class TrustedCertificateConfiguration : IEntityTypeConfiguration<TrustedCertificate>
{
    /// <inheritdoc />
    public void Configure(EntityTypeBuilder<TrustedCertificate> builder)
    {
        builder.ToTable("trusted_certificates");

        builder.HasKey(tc => tc.Id);

        builder.Property(tc => tc.TenantId).IsRequired();
        builder.Property(tc => tc.SubjectDn).HasMaxLength(1024).IsRequired();
        builder.Property(tc => tc.IssuerDn).HasMaxLength(1024).IsRequired();
        builder.Property(tc => tc.Thumbprint).HasMaxLength(128).IsRequired();
        builder.Property(tc => tc.CertificatePem).IsRequired();
        builder.Property(tc => tc.IsActive).IsRequired();
        builder.Property(tc => tc.ExpiresAt).IsRequired();
        builder.Property(tc => tc.CreatedAt).IsRequired();

        // Each thumbprint must be unique within a tenant (prevents duplicate registrations).
        builder.HasIndex(tc => new { tc.Thumbprint, tc.TenantId }).IsUnique();

        // Fast lookup of all trusted certificates for a given tenant.
        builder.HasIndex(tc => tc.TenantId);
    }
}
