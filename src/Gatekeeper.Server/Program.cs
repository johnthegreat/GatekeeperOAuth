using Gatekeeper.Server.Configuration;
using Gatekeeper.Server.GraphQL;
using Gatekeeper.Server.Middleware;
using Serilog;
using Serilog.Events;
using Serilog.Formatting.Compact;

// ── Bootstrap logger (captures startup errors) ──────────────────
Log.Logger = new LoggerConfiguration()
    .MinimumLevel.Override("Microsoft", LogEventLevel.Information)
    .Enrich.FromLogContext()
    .WriteTo.Console(new RenderedCompactJsonFormatter())
    .CreateBootstrapLogger();

try
{
    Log.Information("Starting Gatekeeper server");

    var builder = WebApplication.CreateBuilder(args);

    // ── Serilog ─────────────────────────────────────────────────
    builder.Services.AddHttpContextAccessor();
    builder.Host.UseSerilog((context, services, configuration) => configuration
        .ReadFrom.Configuration(context.Configuration)
        .ReadFrom.Services(services)
        .Enrich.FromLogContext()
        .Enrich.WithProperty("Application", "Gatekeeper")
        .Enrich.With(new CorrelationIdEnricher(
            services.GetRequiredService<IHttpContextAccessor>()))
        .WriteTo.Console(new RenderedCompactJsonFormatter()));

    // ── Services ────────────────────────────────────────────────
    builder.Services.AddControllers()
        .AddJsonOptions(o => o.JsonSerializerOptions.PropertyNamingPolicy = System.Text.Json.JsonNamingPolicy.SnakeCaseLower);

    // Register application/scim+json as a valid JSON media type (RFC 7644 section 3.1).
    // Post-configure so formatters have been populated by AddControllers.
    builder.Services.PostConfigure<Microsoft.AspNetCore.Mvc.MvcOptions>(options =>
    {
        foreach (var formatter in options.InputFormatters)
        {
            if (formatter is Microsoft.AspNetCore.Mvc.Formatters.SystemTextJsonInputFormatter jsonFormatter)
            {
                jsonFormatter.SupportedMediaTypes.Add("application/scim+json");
            }
        }
        foreach (var formatter in options.OutputFormatters)
        {
            if (formatter is Microsoft.AspNetCore.Mvc.Formatters.SystemTextJsonOutputFormatter jsonFormatter)
            {
                jsonFormatter.SupportedMediaTypes.Add("application/scim+json");
            }
        }
    });

    builder.Services.AddOpenApi();
    builder.Services.AddHealthChecks();

    // ── Gatekeeper services ─────────────────────────────────────
    builder.Services.AddGatekeeperOptions(builder.Configuration);
    builder.Services.AddGatekeeperPersistence(builder.Configuration);
    builder.Services.AddGatekeeperCoreServices();
    builder.Services.AddGatekeeperInfrastructure();
    builder.Services.AddGatekeeperCors(builder.Configuration);
    builder.Services.AddGatekeeperTelemetry(builder.Configuration);
    builder.Services.AddGatekeeperGraphQL(builder.Configuration);

    var app = builder.Build();

    // ── Middleware pipeline ──────────────────────────────────────
    // Correlation ID must come first so all downstream middleware and logs have it.
    app.UseMiddleware<CorrelationIdMiddleware>();
    app.UseMiddleware<TenantResolutionMiddleware>();
    app.UseMiddleware<SecurityHeadersMiddleware>();
    app.UseMiddleware<CsrfValidationMiddleware>();
    app.UseMiddleware<RateLimitingMiddleware>();

    app.UseSerilogRequestLogging(options =>
    {
        options.EnrichDiagnosticContext = (diagnosticContext, httpContext) =>
        {
            if (httpContext.Items.TryGetValue("CorrelationId", out object? value) && value is not null)
                diagnosticContext.Set("CorrelationId", value);
        };
    });

    if (app.Environment.IsDevelopment())
    {
        app.MapOpenApi();
    }

    app.UseMiddleware<AdminApiKeyMiddleware>();
    app.UseMiddleware<AuditLoggingMiddleware>();

    app.UseHttpsRedirection();
    app.UseCors("GatekeeperGlobal");
    app.UseAuthorization();
    app.MapHealthChecks("/health");
    app.UseWebSockets();
    app.MapGraphQL("/graphql");
    app.MapControllers();

    app.Run();
}
catch (Exception ex)
{
    Log.Fatal(ex, "Gatekeeper server terminated unexpectedly");
}
finally
{
    Log.CloseAndFlush();
}

// Required for WebApplicationFactory<Program> in integration tests
public partial class Program { }
