using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

/// <summary>
/// EF Core entity configuration for <see cref="AuthorizationDetail"/>.
/// </summary>
public sealed class AuthorizationDetailConfiguration : IEntityTypeConfiguration<AuthorizationDetail>
{
    /// <inheritdoc />
    public void Configure(EntityTypeBuilder<AuthorizationDetail> builder)
    {
        builder.ToTable("authorization_details");

        builder.HasKey(d => d.Id);

        builder.Property(d => d.Type).IsRequired().HasMaxLength(256);
        builder.Property(d => d.AccessTokenJti).HasMaxLength(512);
        builder.Property(d => d.Identifier).HasMaxLength(1024);

        // Store JSON array fields as jsonb for efficient querying.
        builder.Property(d => d.Locations).HasColumnType("jsonb");
        builder.Property(d => d.Actions).HasColumnType("jsonb");
        builder.Property(d => d.DataTypes).HasColumnType("jsonb");
        builder.Property(d => d.CustomFieldsJson).HasColumnType("jsonb");

        builder.Property(d => d.CreatedAt).IsRequired();

        builder.HasIndex(d => d.AuthorizationCodeId);
        builder.HasIndex(d => d.AccessTokenJti);
        builder.HasIndex(d => d.TenantId);
        builder.HasIndex(d => new { d.TenantId, d.Type });
    }
}
