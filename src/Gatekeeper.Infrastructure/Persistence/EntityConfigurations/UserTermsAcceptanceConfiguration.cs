using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

public sealed class UserTermsAcceptanceConfiguration : IEntityTypeConfiguration<UserTermsAcceptance>
{
    public void Configure(EntityTypeBuilder<UserTermsAcceptance> builder)
    {
        builder.ToTable("user_terms_acceptances");

        builder.HasKey(uta => uta.Id);
        builder.Property(uta => uta.IpAddress).HasMaxLength(45);

        builder.HasIndex(uta => new { uta.UserId, uta.TermsOfServiceId }).IsUnique();
        builder.HasIndex(uta => uta.TermsOfServiceId);

        builder.HasOne(uta => uta.User).WithMany(u => u.TermsAcceptances).HasForeignKey(uta => uta.UserId).OnDelete(DeleteBehavior.Cascade);
        builder.HasOne(uta => uta.TermsOfService).WithMany().HasForeignKey(uta => uta.TermsOfServiceId).OnDelete(DeleteBehavior.Restrict);
    }
}
