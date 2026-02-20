using Gatekeeper.Core.Interfaces;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;

namespace Gatekeeper.Infrastructure.Persistence;

/// <summary>
/// Design-time factory for EF Core CLI (dotnet ef migrations add, etc.).
/// Uses a placeholder connection string — never used at runtime.
/// </summary>
public sealed class DesignTimeDbContextFactory : IDesignTimeDbContextFactory<GatekeeperDbContext>
{
    public GatekeeperDbContext CreateDbContext(string[] args)
    {
        DbContextOptionsBuilder<GatekeeperDbContext> optionsBuilder = new();
        optionsBuilder.UseNpgsql("Host=localhost;Database=gatekeeper;Username=gatekeeper;Password=gatekeeper");

        return new GatekeeperDbContext(optionsBuilder.Options, new DefaultTenantProvider());
    }
}
