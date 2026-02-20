using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

public sealed class PushedAuthorizationRequestConfiguration : IEntityTypeConfiguration<PushedAuthorizationRequest>
{
    public void Configure(EntityTypeBuilder<PushedAuthorizationRequest> builder)
    {
        builder.ToTable("pushed_authorization_requests");

        builder.HasKey(par => par.Id);
        builder.Property(par => par.RequestUri).HasMaxLength(256).IsRequired();
        builder.Property(par => par.ParametersJson).HasColumnType("jsonb").IsRequired();

        builder.HasIndex(par => par.RequestUri).IsUnique();
        builder.HasIndex(par => par.ExpiresAt);

        builder.HasOne(par => par.Client).WithMany().HasForeignKey(par => par.ClientId).OnDelete(DeleteBehavior.Cascade);
        builder.HasOne(par => par.Tenant).WithMany().HasForeignKey(par => par.TenantId).OnDelete(DeleteBehavior.Cascade);
    }
}
