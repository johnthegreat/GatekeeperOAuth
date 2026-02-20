using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

public sealed class ApiKeyConfiguration : IEntityTypeConfiguration<ApiKey>
{
    public void Configure(EntityTypeBuilder<ApiKey> builder)
    {
        builder.ToTable("api_keys");

        builder.HasKey(ak => ak.Id);
        builder.Property(ak => ak.Name).HasMaxLength(256).IsRequired();
        builder.Property(ak => ak.KeyHash).HasMaxLength(512).IsRequired();
        builder.Property(ak => ak.KeyPrefix).HasMaxLength(8).IsRequired();
        builder.Property(ak => ak.Scopes).HasMaxLength(2048).IsRequired();

        builder.HasIndex(ak => ak.KeyHash).IsUnique();
        builder.HasIndex(ak => ak.KeyPrefix);
        builder.HasIndex(ak => ak.TenantId);

        builder.HasOne(ak => ak.Tenant).WithMany().HasForeignKey(ak => ak.TenantId).OnDelete(DeleteBehavior.Restrict);
    }
}
