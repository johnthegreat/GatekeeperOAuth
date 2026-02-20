using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

public sealed class ClientRedirectUriConfiguration : IEntityTypeConfiguration<ClientRedirectUri>
{
    public void Configure(EntityTypeBuilder<ClientRedirectUri> builder)
    {
        builder.ToTable("client_redirect_uris");

        builder.HasKey(r => r.Id);
        builder.Property(r => r.Uri).HasMaxLength(2048).IsRequired();

        builder.HasIndex(r => r.ClientId);

        builder.HasOne(r => r.Client).WithMany(c => c.RedirectUris).HasForeignKey(r => r.ClientId).OnDelete(DeleteBehavior.Cascade);
    }
}
