using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

/// <summary>
/// EF Core entity configuration for <see cref="ClientBranding"/>.
/// </summary>
public sealed class ClientBrandingConfiguration : IEntityTypeConfiguration<ClientBranding>
{
    /// <inheritdoc />
    public void Configure(EntityTypeBuilder<ClientBranding> builder)
    {
        builder.ToTable("client_brandings");

        builder.HasKey(b => b.Id);

        builder.Property(b => b.ClientId).IsRequired();
        builder.Property(b => b.LogoUrl).HasMaxLength(2048);
        builder.Property(b => b.PrimaryColor).HasMaxLength(16);
        builder.Property(b => b.ClientUri).HasMaxLength(2048);
        builder.Property(b => b.PolicyUri).HasMaxLength(2048);
        builder.Property(b => b.TosUri).HasMaxLength(2048);
        builder.Property(b => b.ContactEmail).HasMaxLength(256);
        builder.Property(b => b.CreatedAt).IsRequired();

        // One-to-one: each client has at most one branding record
        builder.HasIndex(b => b.ClientId).IsUnique();

        builder.HasOne(b => b.Client)
            .WithOne(c => c.Branding)
            .HasForeignKey<ClientBranding>(b => b.ClientId)
            .OnDelete(DeleteBehavior.Cascade);
    }
}
