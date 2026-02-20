using System.Security.Cryptography;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Security;

/// <summary>
/// Manages certificate pins for a tenant and validates presented certificates
/// against those pins to prevent certificate substitution attacks.
/// </summary>
public sealed class CertificatePinningService : ICertificatePinningService
{
    private readonly GatekeeperDbContext _db;
    private readonly ILogger<CertificatePinningService> _logger;

    /// <summary>
    /// Initialises a new instance of <see cref="CertificatePinningService"/>.
    /// </summary>
    /// <param name="db">The database context for pin storage and lookup.</param>
    /// <param name="logger">Logger for structured diagnostic output.</param>
    public CertificatePinningService(
        GatekeeperDbContext db,
        ILogger<CertificatePinningService> logger)
    {
        _db = db;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<bool> ValidatePinAsync(
        string thumbprint,
        Guid? clientId,
        Guid tenantId,
        CancellationToken ct)
    {
        // Retrieve all active pins scoped to this tenant and optionally this client.
        List<CertificatePin> pins = await _db.CertificatePins
            .AsNoTracking()
            .Where(p =>
                p.TenantId == tenantId &&
                p.IsActive &&
                (p.ClientId == clientId || p.ClientId == null))
            .ToListAsync(ct);

        // If no pins are registered, fail-open (no constraint to enforce).
        if (pins.Count == 0)
        {
            _logger.LogDebug(
                "No certificate pins registered for tenant {TenantId}, client {ClientId} — allowing",
                tenantId, clientId);
            return true;
        }

        // Check if the presented thumbprint matches any active pin.
        bool matched = pins.Exists(p =>
            string.Equals(p.Thumbprint, thumbprint, StringComparison.OrdinalIgnoreCase));

        if (!matched)
        {
            _logger.LogWarning(
                "Certificate pin validation failed for thumbprint {Thumbprint}, tenant {TenantId}, client {ClientId}",
                thumbprint, tenantId, clientId);
        }
        else
        {
            _logger.LogDebug(
                "Certificate pin validated for thumbprint {Thumbprint}, tenant {TenantId}, client {ClientId}",
                thumbprint, tenantId, clientId);
        }

        return matched;
    }

    /// <inheritdoc />
    public async Task AddPinAsync(
        CertificatePinDto pin,
        Guid tenantId,
        CancellationToken ct)
    {
        CertificatePin entity = new()
        {
            Id = Guid.NewGuid(),
            TenantId = tenantId,
            ClientId = pin.ClientId,
            SubjectDn = pin.SubjectDn,
            Thumbprint = pin.Thumbprint,
            PinType = pin.PinType,
            IsActive = true,
            CreatedAt = DateTimeOffset.UtcNow
        };

        _db.CertificatePins.Add(entity);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation(
            "Added certificate pin {PinId} (type={PinType}) for tenant {TenantId}, client {ClientId}",
            entity.Id, entity.PinType, tenantId, pin.ClientId);
    }

    /// <inheritdoc />
    public async Task RemovePinAsync(Guid pinId, CancellationToken ct)
    {
        CertificatePin? pin = await _db.CertificatePins
            .FirstOrDefaultAsync(p => p.Id == pinId, ct);

        if (pin is null)
        {
            _logger.LogWarning("Attempted to remove non-existent certificate pin {PinId}", pinId);
            return;
        }

        // Hard-delete — certificate pins are not soft-deleted because a stale pin
        // could inadvertently allow a compromised certificate.
        _db.CertificatePins.Remove(pin);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation(
            "Removed certificate pin {PinId} for tenant {TenantId}, client {ClientId}",
            pinId, pin.TenantId, pin.ClientId);
    }
}
