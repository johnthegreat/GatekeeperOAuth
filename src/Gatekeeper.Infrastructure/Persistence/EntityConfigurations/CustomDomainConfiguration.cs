using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

/// <summary>
/// EF Core entity configuration for <see cref="CustomDomain"/>.
/// </summary>
public sealed class CustomDomainConfiguration : IEntityTypeConfiguration<CustomDomain>
{
    /// <inheritdoc />
    public void Configure(EntityTypeBuilder<CustomDomain> builder)
    {
        builder.ToTable("custom_domains");

        builder.HasKey(d => d.Id);

        builder.Property(d => d.Domain)
               .HasMaxLength(253)
               .IsRequired();

        builder.Property(d => d.VerificationToken)
               .HasMaxLength(128);

        builder.HasIndex(d => d.Domain)
               .IsUnique();

        builder.HasIndex(d => d.OrganizationId);

        builder.HasOne(d => d.Organization)
               .WithMany(o => o.CustomDomains)
               .HasForeignKey(d => d.OrganizationId)
               .OnDelete(DeleteBehavior.Cascade);
    }
}
