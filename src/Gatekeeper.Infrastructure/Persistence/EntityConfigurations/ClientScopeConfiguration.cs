using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

public sealed class ClientScopeConfiguration : IEntityTypeConfiguration<ClientScope>
{
    public void Configure(EntityTypeBuilder<ClientScope> builder)
    {
        builder.ToTable("client_scopes");

        builder.HasKey(cs => cs.Id);

        builder.HasIndex(cs => new { cs.ClientId, cs.ScopeId }).IsUnique();

        builder.HasOne(cs => cs.Client).WithMany(c => c.Scopes).HasForeignKey(cs => cs.ClientId).OnDelete(DeleteBehavior.Cascade);
        builder.HasOne(cs => cs.Scope).WithMany().HasForeignKey(cs => cs.ScopeId).OnDelete(DeleteBehavior.Restrict);
    }
}
