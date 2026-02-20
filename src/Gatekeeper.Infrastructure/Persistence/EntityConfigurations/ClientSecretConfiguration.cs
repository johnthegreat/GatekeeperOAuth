using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

public sealed class ClientSecretConfiguration : IEntityTypeConfiguration<ClientSecret>
{
    public void Configure(EntityTypeBuilder<ClientSecret> builder)
    {
        builder.ToTable("client_secrets");

        builder.HasKey(s => s.Id);
        builder.Property(s => s.HashedValue).HasMaxLength(1024).IsRequired();
        builder.Property(s => s.Description).HasMaxLength(512);

        builder.HasIndex(s => s.ClientId);

        builder.HasOne(s => s.Client).WithMany(c => c.Secrets).HasForeignKey(s => s.ClientId).OnDelete(DeleteBehavior.Cascade);
    }
}
