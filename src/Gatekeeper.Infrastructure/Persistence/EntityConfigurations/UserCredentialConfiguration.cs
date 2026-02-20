using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

public sealed class UserCredentialConfiguration : IEntityTypeConfiguration<UserCredential>
{
    public void Configure(EntityTypeBuilder<UserCredential> builder)
    {
        builder.ToTable("user_credentials");

        builder.HasKey(c => c.Id);
        builder.Property(c => c.CredentialType).HasConversion<string>().HasMaxLength(32).IsRequired();
        builder.Property(c => c.HashedValue).HasMaxLength(1024).IsRequired();
        builder.Property(c => c.Salt).HasMaxLength(256);

        builder.HasIndex(c => c.UserId);

        builder.HasOne(c => c.User).WithMany(u => u.Credentials).HasForeignKey(c => c.UserId).OnDelete(DeleteBehavior.Cascade);
    }
}
