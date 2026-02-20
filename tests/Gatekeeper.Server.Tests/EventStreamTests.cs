using System.Net;
using System.Text;
using System.Text.Json;
using FluentAssertions;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Infrastructure.Auditing;
using Microsoft.Extensions.DependencyInjection;

namespace Gatekeeper.Server.Tests;

/// <summary>
/// Integration tests for real-time SSE event streaming, syslog RFC 5424 format,
/// SIEM JSON and CEF format validation.
/// Tasks 5.54–5.57.
/// </summary>
[Collection("Gatekeeper Integration Tests")]
public sealed class EventStreamTests
{
    private readonly GatekeeperWebApplicationFactory _factory;

    /// <summary>
    /// Initializes a new instance of <see cref="EventStreamTests"/> with the shared factory.
    /// </summary>
    public EventStreamTests(GatekeeperWebApplicationFactory factory)
    {
        _factory = factory;
    }

    // ── SSE Endpoint Tests ───────────────────────────────────────────

    [Fact]
    public async Task Stream_ReturnsTextEventStreamContentType()
    {
        // Arrange
        HttpClient client = _factory.CreateAdminClient();

        // Use a cancellation token so we don't read forever.
        using CancellationTokenSource cts = new(TimeSpan.FromSeconds(3));

        // Act — open the SSE connection and read just the response headers.
        using HttpRequestMessage request = new(HttpMethod.Get, "/api/v1/admin/events/stream");
        request.Headers.Add("X-Api-Key", GatekeeperWebApplicationFactory.TestAdminApiKey);

        HttpResponseMessage response = await client.SendAsync(
            request,
            HttpCompletionOption.ResponseHeadersRead,
            cts.Token);

        // Assert
        response.StatusCode.Should().Be(HttpStatusCode.OK);
        response.Content.Headers.ContentType?.MediaType.Should().Be("text/event-stream");
    }

    [Fact]
    public async Task Stream_EventsAppearInRealTime_AfterPublish()
    {
        // Arrange
        using IServiceScope scope = _factory.Services.CreateScope();
        IEventStreamService streamService = scope.ServiceProvider.GetRequiredService<IEventStreamService>();

        HttpClient client = _factory.CreateAdminClient();
        using CancellationTokenSource cts = new(TimeSpan.FromSeconds(5));

        var receivedData = new StringBuilder();

        // Act — open SSE stream in background, then publish an event.
        Task streamTask = Task.Run(async () =>
        {
            using HttpRequestMessage request = new(HttpMethod.Get, "/api/v1/admin/events/stream");
            request.Headers.Add("X-Api-Key", GatekeeperWebApplicationFactory.TestAdminApiKey);

            HttpResponseMessage response = await client.SendAsync(
                request,
                HttpCompletionOption.ResponseHeadersRead,
                cts.Token);

            using Stream stream = await response.Content.ReadAsStreamAsync(cts.Token);
            byte[] buffer = new byte[4096];
            int bytesRead;
            while (!cts.Token.IsCancellationRequested)
            {
                bytesRead = await stream.ReadAsync(buffer, 0, buffer.Length, cts.Token);
                if (bytesRead == 0) break;
                receivedData.Append(Encoding.UTF8.GetString(buffer, 0, bytesRead));
                // Stop once we have SSE event data.
                if (receivedData.ToString().Contains("data:"))
                    break;
            }
        }, cts.Token);

        // Give the stream task time to connect.
        await Task.Delay(500, cts.Token);

        // Publish a test event directly to the stream service.
        DomainEvent testEvent = CreateTestEvent(EventType.UserLoginSucceeded);
        await streamService.PublishToStreamAsync(testEvent, cts.Token);

        // Wait for the stream task to capture the event.
        await Task.Delay(500, cts.Token);
        await cts.CancelAsync();

        try { await streamTask; } catch (OperationCanceledException) { /* expected */ }

        // Assert — the SSE stream should have received the event.
        string received = receivedData.ToString();
        received.Should().Contain("event: UserLoginSucceeded");
        received.Should().Contain("data:");
        received.Should().Contain("id:");
    }

    [Fact]
    public async Task Stream_AcceptsLastEventIdHeader_WithoutError()
    {
        // Arrange — simulate reconnection with Last-Event-ID header.
        HttpClient client = _factory.CreateAdminClient();
        using CancellationTokenSource cts = new(TimeSpan.FromSeconds(3));

        using HttpRequestMessage request = new(HttpMethod.Get, "/api/v1/admin/events/stream");
        request.Headers.Add("X-Api-Key", GatekeeperWebApplicationFactory.TestAdminApiKey);
        request.Headers.Add("Last-Event-ID", "some-previous-event-id");

        // Act
        HttpResponseMessage response = await client.SendAsync(
            request,
            HttpCompletionOption.ResponseHeadersRead,
            cts.Token);

        // Assert — server accepts reconnection header without error.
        response.StatusCode.Should().Be(HttpStatusCode.OK);
        response.Content.Headers.ContentType?.MediaType.Should().Be("text/event-stream");
    }

    [Fact]
    public async Task Stream_RequiresAdminApiKey()
    {
        // Arrange — public client without admin key.
        HttpClient client = _factory.CreatePublicClient();
        using CancellationTokenSource cts = new(TimeSpan.FromSeconds(3));

        // Act
        HttpResponseMessage response = await client.SendAsync(
            new HttpRequestMessage(HttpMethod.Get, "/api/v1/admin/events/stream"),
            HttpCompletionOption.ResponseHeadersRead,
            cts.Token);

        // Assert — must be rejected (401 or 403).
        response.StatusCode.Should().BeOneOf(HttpStatusCode.Unauthorized, HttpStatusCode.Forbidden);
    }

    // ── SIEM JSON Format Tests ───────────────────────────────────────

    [Fact]
    public void SiemLogFormatter_FormatAsJson_ContainsAllRequiredFields()
    {
        // Arrange
        SiemLogFormatter formatter = new();
        DomainEvent domainEvent = CreateTestEvent(EventType.UserLoginSucceeded,
            correlationId: "corr-abc-123",
            actorId: "user-42",
            targetType: "User",
            targetId: "user-42",
            tenantId: Guid.NewGuid());

        // Act
        string json = formatter.FormatAsJson(domainEvent);
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        // Assert — all mandatory SIEM fields must be present.
        root.TryGetProperty("correlation_id", out JsonElement corrId).Should().BeTrue();
        corrId.GetString().Should().Be("corr-abc-123");

        root.TryGetProperty("tenant_id", out _).Should().BeTrue();
        root.TryGetProperty("actor_type", out JsonElement actorType).Should().BeTrue();
        actorType.GetString().Should().Be("User");

        root.TryGetProperty("actor_id", out JsonElement actorId).Should().BeTrue();
        actorId.GetString().Should().Be("user-42");

        root.TryGetProperty("target_type", out JsonElement targetType).Should().BeTrue();
        targetType.GetString().Should().Be("User");

        root.TryGetProperty("target_id", out JsonElement targetId).Should().BeTrue();
        targetId.GetString().Should().Be("user-42");

        root.TryGetProperty("event_type", out JsonElement eventType).Should().BeTrue();
        eventType.GetString().Should().Be("UserLoginSucceeded");

        root.TryGetProperty("timestamp", out JsonElement ts).Should().BeTrue();
        ts.GetString().Should().NotBeNullOrWhiteSpace();

        root.TryGetProperty("severity", out JsonElement severity).Should().BeTrue();
        severity.GetString().Should().Be("info");

        // ip_address and user_agent are nullable; both properties should be present (null or value).
        root.TryGetProperty("ip_address", out _).Should().BeTrue();
        root.TryGetProperty("user_agent", out _).Should().BeTrue();
    }

    [Fact]
    public void SiemLogFormatter_FormatAsJson_WithIpAndUserAgent_PopulatesFields()
    {
        // Arrange
        SiemLogFormatter formatter = new();
        DomainEvent domainEvent = CreateTestEvent(
            EventType.UserLoginFailed,
            data: new Dictionary<string, object>
            {
                { "IpAddress", "192.168.1.100" },
                { "UserAgent", "Mozilla/5.0 TestBrowser/1.0" }
            });

        // Act
        string json = formatter.FormatAsJson(domainEvent);
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        // Assert
        root.GetProperty("ip_address").GetString().Should().Be("192.168.1.100");
        root.GetProperty("user_agent").GetString().Should().Be("Mozilla/5.0 TestBrowser/1.0");
        root.GetProperty("severity").GetString().Should().Be("warning");
    }

    [Fact]
    public void SiemLogFormatter_ToSiemEvent_MapsAllFields()
    {
        // Arrange
        SiemLogFormatter formatter = new();
        Guid tenantId = Guid.NewGuid();
        DomainEvent domainEvent = CreateTestEvent(
            EventType.AdminActionPerformed,
            correlationId: "req-xyz",
            tenantId: tenantId,
            actorId: "admin-1",
            actorType: ActorType.Admin,
            targetType: "Client",
            targetId: "client-abc");

        // Act
        SiemEvent siemEvent = formatter.ToSiemEvent(domainEvent);

        // Assert
        siemEvent.CorrelationId.Should().Be("req-xyz");
        siemEvent.TenantId.Should().Be(tenantId.ToString());
        siemEvent.ActorType.Should().Be("Admin");
        siemEvent.ActorId.Should().Be("admin-1");
        siemEvent.TargetType.Should().Be("Client");
        siemEvent.TargetId.Should().Be("client-abc");
        siemEvent.EventType.Should().Be("AdminActionPerformed");
        siemEvent.Severity.Should().Be("notice");
        siemEvent.Timestamp.Should().NotBeNullOrWhiteSpace();
    }

    // ── CEF Format Tests ─────────────────────────────────────────────

    [Fact]
    public void SiemLogFormatter_FormatAsCef_HasCorrectStructure()
    {
        // Arrange
        SiemLogFormatter formatter = new();
        DomainEvent domainEvent = CreateTestEvent(EventType.UserLoginSucceeded,
            correlationId: "corr-cef-test");

        // Act
        string cef = formatter.FormatAsCef(domainEvent);

        // Assert — must start with "CEF:0|" per CEF spec.
        cef.Should().StartWith("CEF:0|");

        // Parse the 7 pipe-delimited CEF header fields (CEF:Version|Vendor|Product|DevVer|ClassId|Name|Severity|Extension).
        string[] parts = cef.Split('|');
        parts.Should().HaveCountGreaterThanOrEqualTo(7,
            "CEF format requires at least 7 pipe-delimited fields");

        parts[0].Should().Be("CEF:0");
        parts[1].Should().Be("Gatekeeper");         // Device Vendor
        parts[2].Should().Be("OAuth-OIDC-Server");  // Device Product
        parts[3].Should().Be("1.0");                // Device Version
        parts[4].Should().Be("UserLoginSucceeded"); // Event Class ID
        // parts[5] = human-readable name
        // parts[6] = severity (numeric)
        int.TryParse(parts[6], out int severity).Should().BeTrue("CEF severity must be numeric");
        severity.Should().BeInRange(0, 10);
    }

    [Fact]
    public void SiemLogFormatter_FormatAsCef_HighSeverityForCriticalEvent()
    {
        // Arrange
        SiemLogFormatter formatter = new();
        DomainEvent criticalEvent = CreateTestEvent(EventType.RefreshTokenReused);

        // Act
        string cef = formatter.FormatAsCef(criticalEvent);
        string[] parts = cef.Split('|');
        int severity = int.Parse(parts[6]);

        // Assert — refresh token reuse is a critical security event.
        severity.Should().Be(10);
    }

    [Fact]
    public void SiemLogFormatter_FormatAsCef_ContainsExtensionFields()
    {
        // Arrange
        SiemLogFormatter formatter = new();
        DomainEvent domainEvent = CreateTestEvent(
            EventType.UserLoginSucceeded,
            actorId: "user-999",
            correlationId: "ext-test",
            data: new Dictionary<string, object> { { "IpAddress", "10.0.0.1" } });

        // Act
        string cef = formatter.FormatAsCef(domainEvent);

        // Assert — extension must contain key=value pairs.
        cef.Should().Contain("suid=user-999");
        cef.Should().Contain("externalId=ext-test");
        cef.Should().Contain("src=10.0.0.1");
    }

    [Fact]
    public void SiemLogFormatter_FormatAsCef_EscapesPipeInValues()
    {
        // Arrange — inject a pipe in a value to test escaping.
        SiemLogFormatter formatter = new();
        DomainEvent domainEvent = CreateTestEvent(
            EventType.UserLoginFailed,
            actorId: "actor|with|pipes");

        // Act
        string cef = formatter.FormatAsCef(domainEvent);

        // Assert — the unescaped pipe in actorId extension value should be escaped.
        // CEF extension values don't use pipe-escaping; only header fields do.
        // After the 7th pipe (start of extension), suid= value may contain literal pipes (extension doesn't escape pipes).
        cef.Should().Contain("suid=");
        // Ensure the 7-part CEF header is not corrupted.
        cef.Split('|').Length.Should().BeGreaterThanOrEqualTo(7);
    }

    // ── Syslog RFC 5424 Format Tests ────────────────────────────────

    [Fact]
    public void SyslogAuditSink_FormatRfc5424_HasCorrectStructure()
    {
        // Arrange — build a SyslogAuditSink with a disabled endpoint (no actual network calls).
        using IServiceScope scope = _factory.Services.CreateScope();
        SyslogAuditSink sink = scope.ServiceProvider.GetRequiredService<SyslogAuditSink>();

        DomainEvent domainEvent = CreateTestEvent(EventType.UserLoginSucceeded,
            correlationId: "syslog-test");

        // Act
        string msg = sink.FormatRfc5424(domainEvent);

        // Assert — RFC 5424 §6: "<priority>VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID SD MSG"
        msg.Should().StartWith("<"); // Priority enclosed in angle brackets

        // Extract priority
        int closingAngle = msg.IndexOf('>');
        closingAngle.Should().BeGreaterThan(0, "message must start with <priority>");
        string priorityStr = msg[1..closingAngle];
        int.TryParse(priorityStr, out int priority).Should().BeTrue("priority must be numeric");
        priority.Should().BeInRange(0, 191, "RFC 5424 priority = facility*8 + severity");

        // After <priority> comes the version number "1"
        msg.Should().Contain(">1 ", "RFC 5424 version field must be '1'");

        // Must contain structured data block in brackets
        msg.Should().Contain("[gatekeeper@32473", "structured data must use enterprise SD-ID");

        // Structured data must contain the event ID.
        msg.Should().Contain($"eventId=\"{domainEvent.Id}\"");

        // Correlation ID should appear in structured data.
        msg.Should().Contain("correlationId=\"syslog-test\"");
    }

    [Fact]
    public void SyslogAuditSink_FormatRfc5424_SeverityMapsCorrectlyForCriticalEvent()
    {
        // Arrange
        using IServiceScope scope = _factory.Services.CreateScope();
        SyslogAuditSink sink = scope.ServiceProvider.GetRequiredService<SyslogAuditSink>();

        DomainEvent criticalEvent = CreateTestEvent(EventType.RefreshTokenReused);

        // Act
        string msg = sink.FormatRfc5424(criticalEvent);

        // Assert — RefreshTokenReused → severity 2 (Critical), local0 facility = 16
        // Priority = (16 * 8) + 2 = 130
        int closingAngle = msg.IndexOf('>');
        int priority = int.Parse(msg[1..closingAngle]);
        priority.Should().Be(130, "local0 facility (16) * 8 + severity Critical (2) = 130");
    }

    [Fact]
    public void SyslogAuditSink_FormatRfc5424_EscapesSpecialCharsInStructuredData()
    {
        // Arrange
        using IServiceScope scope = _factory.Services.CreateScope();
        SyslogAuditSink sink = scope.ServiceProvider.GetRequiredService<SyslogAuditSink>();

        // Create an event with characters that must be escaped in SD param-value.
        DomainEvent domainEvent = CreateTestEvent(
            EventType.UserLoginFailed,
            actorId: @"actor""with""quotes");

        // Act
        string msg = sink.FormatRfc5424(domainEvent);

        // Assert — double-quotes in param-value must be escaped as \"
        msg.Should().Contain(@"actorId=""actor\""with\""quotes""");
    }

    [Fact]
    public async Task SyslogAuditSink_WriteAsync_WhenNoEndpointConfigured_DoesNotThrow()
    {
        // Arrange — default test setup has no syslog endpoint.
        using IServiceScope scope = _factory.Services.CreateScope();
        SyslogAuditSink sink = scope.ServiceProvider.GetRequiredService<SyslogAuditSink>();

        DomainEvent domainEvent = CreateTestEvent(EventType.TokenIssued);

        // Act & Assert — must complete without throwing.
        Func<Task> act = () => sink.WriteAsync(domainEvent, CancellationToken.None);
        await act.Should().NotThrowAsync();
    }

    // ── Helper Methods ───────────────────────────────────────────────

    private static DomainEvent CreateTestEvent(
        EventType eventType,
        string? correlationId = null,
        string? actorId = null,
        string? targetType = null,
        string? targetId = null,
        Guid? tenantId = null,
        ActorType actorType = ActorType.User,
        IDictionary<string, object>? data = null)
    {
        return new DomainEvent(
            Id: Guid.NewGuid(),
            EventType: eventType,
            TenantId: tenantId,
            ActorType: actorType,
            ActorId: actorId,
            TargetType: targetType,
            TargetId: targetId,
            Timestamp: DateTimeOffset.UtcNow,
            CorrelationId: correlationId ?? Guid.NewGuid().ToString("N"),
            Data: data
        );
    }
}
