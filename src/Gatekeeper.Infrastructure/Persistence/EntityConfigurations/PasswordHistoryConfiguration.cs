using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

public sealed class PasswordHistoryConfiguration : IEntityTypeConfiguration<PasswordHistory>
{
    public void Configure(EntityTypeBuilder<PasswordHistory> builder)
    {
        builder.ToTable("password_histories");

        builder.HasKey(ph => ph.Id);
        builder.Property(ph => ph.PasswordHash).HasMaxLength(512).IsRequired();

        builder.HasIndex(ph => ph.UserId);

        builder.HasOne(ph => ph.User).WithMany(u => u.PasswordHistories).HasForeignKey(ph => ph.UserId).OnDelete(DeleteBehavior.Cascade);
    }
}
