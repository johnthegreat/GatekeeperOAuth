using System.Security.Cryptography.X509Certificates;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Infrastructure.Configuration;
using Microsoft.Extensions.Options;

namespace Gatekeeper.Server.Middleware;

/// <summary>
/// Middleware that performs mutual TLS (mTLS) client certificate authentication.
/// Extracts the client certificate from the connection, validates it via
/// <see cref="ICertificateAuthService"/>, and attempts to map it to a user or client.
/// Validated certificate information is stored in <c>HttpContext.Items["ClientCertificate"]</c>
/// for use by downstream middleware and controllers.
/// </summary>
public sealed class MtlsMiddleware
{
    private readonly RequestDelegate _next;
    private readonly ILogger<MtlsMiddleware> _logger;

    /// <summary>
    /// Initialises a new instance of <see cref="MtlsMiddleware"/>.
    /// </summary>
    /// <param name="next">The next middleware in the pipeline.</param>
    /// <param name="logger">Logger for structured diagnostic output.</param>
    public MtlsMiddleware(RequestDelegate next, ILogger<MtlsMiddleware> logger)
    {
        _next = next;
        _logger = logger;
    }

    /// <summary>
    /// Processes the request, optionally requiring or validating a client certificate
    /// depending on the configured <see cref="MtlsOptions.EnforcementMode"/>.
    /// </summary>
    /// <param name="context">The current HTTP context.</param>
    /// <param name="options">The mTLS configuration options.</param>
    /// <param name="certAuthService">Service for certificate validation and identity mapping.</param>
    /// <param name="tenantProvider">Provides the current tenant context.</param>
    public async Task InvokeAsync(
        HttpContext context,
        IOptions<MtlsOptions> options,
        ICertificateAuthService certAuthService,
        ITenantProvider tenantProvider)
    {
        MtlsOptions mtlsOptions = options.Value;

        // When enforcement is None, skip all certificate processing.
        if (mtlsOptions.EnforcementMode == CertificateAuthMethod.None)
        {
            await _next(context);
            return;
        }

        X509Certificate2? clientCert = context.Connection.ClientCertificate;
        string requestPath = context.Request.Path.Value ?? string.Empty;

        if (clientCert is null)
        {
            // In Required mode, reject requests to configured paths that lack a certificate.
            if (mtlsOptions.EnforcementMode == CertificateAuthMethod.Required &&
                IsRequiredPath(requestPath, mtlsOptions.RequiredPaths))
            {
                _logger.LogWarning(
                    "mTLS required but no client certificate presented for path {Path}",
                    requestPath);
                context.Response.StatusCode = StatusCodes.Status403Forbidden;
                await context.Response.WriteAsJsonAsync(new
                {
                    error = "certificate_required",
                    error_description = "A valid client certificate is required for this endpoint."
                });
                return;
            }

            // Optional mode or Required mode on a non-required path — continue without cert.
            await _next(context);
            return;
        }

        // Certificate is present — validate it.
        Guid tenantId = tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        byte[] certBytes = clientCert.RawData;

        CertificateAuthResult result = await certAuthService.ValidateClientCertificateAsync(
            certBytes, tenantId, context.RequestAborted);

        if (!result.IsValid)
        {
            // In Required mode on required paths, reject invalid certificates.
            if (mtlsOptions.EnforcementMode == CertificateAuthMethod.Required &&
                IsRequiredPath(requestPath, mtlsOptions.RequiredPaths))
            {
                _logger.LogWarning(
                    "mTLS certificate validation failed for path {Path}: {Errors}",
                    requestPath, string.Join("; ", result.ValidationErrors));
                context.Response.StatusCode = StatusCodes.Status403Forbidden;
                await context.Response.WriteAsJsonAsync(new
                {
                    error = "invalid_certificate",
                    error_description = "The presented client certificate failed validation.",
                    validation_errors = result.ValidationErrors
                });
                return;
            }

            // Optional mode — log the failure but allow the request to proceed.
            _logger.LogInformation(
                "mTLS certificate presented but invalid for path {Path}; proceeding in Optional mode",
                requestPath);
            await _next(context);
            return;
        }

        // Certificate is valid — try to map to user or client.
        string thumbprint = result.Thumbprint!;
        Guid? matchedUserId = await certAuthService.MapCertificateToUserAsync(
            thumbprint, tenantId, context.RequestAborted);
        Guid? matchedClientId = await certAuthService.MapCertificateToClientAsync(
            thumbprint, tenantId, context.RequestAborted);

        // Build an enriched result with the resolved identities.
        CertificateAuthResult enrichedResult = result with
        {
            MatchedUserId = matchedUserId,
            MatchedClientId = matchedClientId
        };

        // Store in HttpContext.Items for downstream consumption.
        context.Items["ClientCertificate"] = enrichedResult;

        _logger.LogInformation(
            "mTLS certificate accepted: subject={SubjectDn}, thumbprint={Thumbprint}, userId={UserId}, clientId={ClientId}",
            enrichedResult.SubjectDn,
            enrichedResult.Thumbprint,
            matchedUserId,
            matchedClientId);

        await _next(context);
    }

    /// <summary>
    /// Determines whether the given request path matches any of the configured required paths.
    /// Matching is case-insensitive and prefix-based.
    /// </summary>
    /// <param name="requestPath">The current request path.</param>
    /// <param name="requiredPaths">The list of path prefixes that require mTLS.</param>
    /// <returns><c>true</c> if the request path starts with any required path prefix.</returns>
    private static bool IsRequiredPath(string requestPath, List<string> requiredPaths)
    {
        if (requiredPaths.Count == 0)
        {
            // When no required paths are configured but mode is Required,
            // treat ALL paths as requiring a certificate.
            return true;
        }

        foreach (string prefix in requiredPaths)
        {
            if (requestPath.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }
}
