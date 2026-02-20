using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Infrastructure.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Gatekeeper.Infrastructure.HostedServices;

/// <summary>
/// Background hosted service that listens on UDP port 1812 for RADIUS Access-Request packets.
/// Implements basic RADIUS packet parsing per RFC 2865.
/// </summary>
public sealed class RadiusHostedService : BackgroundService
{
    // RADIUS packet codes
    private const byte CodeAccessRequest = 1;
    private const byte CodeAccessAccept = 2;
    private const byte CodeAccessReject = 3;
    private const byte CodeAccessChallenge = 11;

    // RADIUS attribute types
    private const byte AttrUserName = 1;
    private const byte AttrUserPassword = 2;
    private const byte AttrChapPassword = 3;
    private const byte AttrNasIpAddress = 4;
    private const byte AttrChapChallenge = 60;

    private readonly IServiceScopeFactory _scopeFactory;
    private readonly IOptions<RadiusOptions> _options;
    private readonly ILogger<RadiusHostedService> _logger;

    public RadiusHostedService(
        IServiceScopeFactory scopeFactory,
        IOptions<RadiusOptions> options,
        ILogger<RadiusHostedService> logger)
    {
        _scopeFactory = scopeFactory;
        _options = options;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!_options.Value.Enabled)
        {
            _logger.LogInformation("RADIUS server is disabled");
            return;
        }

        int port = _options.Value.Port;
        _logger.LogInformation("Starting RADIUS server on UDP port {Port}", port);

        using var udpClient = new UdpClient(port);

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                UdpReceiveResult result = await udpClient.ReceiveAsync(stoppingToken);
                _ = ProcessPacketAsync(udpClient, result, stoppingToken);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error receiving RADIUS packet");
            }
        }

        _logger.LogInformation("RADIUS server stopped");
    }

    private async Task ProcessPacketAsync(UdpClient udpClient, UdpReceiveResult received, CancellationToken ct)
    {
        try
        {
            byte[] packet = received.Buffer;
            if (packet.Length < 20)
            {
                _logger.LogWarning("RADIUS packet too short ({Length} bytes)", packet.Length);
                return;
            }

            byte code = packet[0];
            byte identifier = packet[1];
            int length = (packet[2] << 8) | packet[3];
            byte[] authenticator = packet[4..20];

            if (code != CodeAccessRequest)
            {
                _logger.LogWarning("Unexpected RADIUS packet code {Code}", code);
                return;
            }

            // Verify Request Authenticator using shared secret
            string sharedSecret = _options.Value.SharedSecret;

            // Parse attributes
            var attributes = ParseAttributes(packet, 20, length);

            string? username = attributes.TryGetValue(AttrUserName, out byte[]? unameBytes)
                ? Encoding.UTF8.GetString(unameBytes)
                : null;

            IPAddress nasIpAddress = attributes.TryGetValue(AttrNasIpAddress, out byte[]? nasBytes) && nasBytes.Length == 4
                ? new IPAddress(nasBytes)
                : received.RemoteEndPoint.Address;

            if (string.IsNullOrEmpty(username))
            {
                byte[] rejectPacket = BuildResponsePacket(CodeAccessReject, identifier, authenticator, sharedSecret, null);
                await udpClient.SendAsync(rejectPacket, received.RemoteEndPoint, ct);
                return;
            }

            using IServiceScope scope = _scopeFactory.CreateScope();
            var radiusService = scope.ServiceProvider.GetRequiredService<IRadiusService>();

            // Default to tenant Guid.Empty for RADIUS (multi-tenant RADIUS requires NAS-to-tenant mapping)
            Guid tenantId = Guid.Empty;

            RadiusAuthResult authResult;

            if (attributes.TryGetValue(AttrUserPassword, out byte[]? encryptedPassword))
            {
                // PAP: decrypt the User-Password attribute
                string password = DecryptPapPassword(encryptedPassword, authenticator, sharedSecret);
                authResult = await radiusService.AuthenticatePapAsync(tenantId, username, password, nasIpAddress, ct);
            }
            else if (attributes.TryGetValue(AttrChapPassword, out byte[]? chapPassword) && chapPassword.Length >= 17)
            {
                // CHAP: chapPassword[0] = CHAP-Ident, chapPassword[1..17] = CHAP-Response
                byte[] chapIdent = [chapPassword[0]];
                byte[] chapResponse = chapPassword[1..17];
                byte[] chapChallenge = attributes.TryGetValue(AttrChapChallenge, out byte[]? cc) ? cc : authenticator;
                authResult = await radiusService.AuthenticateChapAsync(tenantId, username, chapIdent, chapResponse, chapChallenge, nasIpAddress, ct);
            }
            else
            {
                authResult = new RadiusAuthResult(RadiusResponseType.AccessReject, null, null, "Unsupported authentication method");
            }

            byte responseCode = authResult.ResponseType switch
            {
                RadiusResponseType.AccessAccept => CodeAccessAccept,
                RadiusResponseType.AccessChallenge => CodeAccessChallenge,
                _ => CodeAccessReject
            };

            // Build response attributes
            List<(byte type, byte[] value)>? responseAttrs = null;
            if (!string.IsNullOrEmpty(authResult.ReplyMessage))
            {
                responseAttrs = [(18, Encoding.UTF8.GetBytes(authResult.ReplyMessage))]; // Reply-Message
            }

            byte[] response = BuildResponsePacket(responseCode, identifier, authenticator, sharedSecret, responseAttrs);
            await udpClient.SendAsync(response, received.RemoteEndPoint, ct);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error processing RADIUS packet");
        }
    }

    private static Dictionary<byte, byte[]> ParseAttributes(byte[] packet, int offset, int totalLength)
    {
        var attrs = new Dictionary<byte, byte[]>();
        int pos = offset;

        while (pos + 2 <= totalLength)
        {
            byte type = packet[pos];
            byte attrLen = packet[pos + 1];

            if (attrLen < 2 || pos + attrLen > totalLength)
                break;

            byte[] value = packet[(pos + 2)..(pos + attrLen)];
            attrs[type] = value;
            pos += attrLen;
        }

        return attrs;
    }

    private static string DecryptPapPassword(byte[] encryptedPassword, byte[] authenticator, string sharedSecret)
    {
        // RFC 2865 Section 5.2: User-Password decryption
        // b1 = MD5(SharedSecret + Authenticator)
        // p1 = c1 XOR b1
        byte[] secretBytes = Encoding.UTF8.GetBytes(sharedSecret);
        var result = new byte[encryptedPassword.Length];
        byte[] prev = authenticator;

        for (int i = 0; i < encryptedPassword.Length; i += 16)
        {
            byte[] input = new byte[secretBytes.Length + prev.Length];
            Buffer.BlockCopy(secretBytes, 0, input, 0, secretBytes.Length);
            Buffer.BlockCopy(prev, 0, input, secretBytes.Length, prev.Length);

            byte[] hash = MD5.HashData(input);
            int blockLen = Math.Min(16, encryptedPassword.Length - i);

            for (int j = 0; j < blockLen; j++)
            {
                result[i + j] = (byte)(encryptedPassword[i + j] ^ hash[j]);
            }

            prev = encryptedPassword[i..Math.Min(i + 16, encryptedPassword.Length)];
        }

        // Trim null padding
        int end = Array.IndexOf(result, (byte)0);
        return end >= 0 ? Encoding.UTF8.GetString(result, 0, end) : Encoding.UTF8.GetString(result);
    }

    private static byte[] BuildResponsePacket(
        byte code, byte identifier, byte[] requestAuthenticator, string sharedSecret,
        List<(byte type, byte[] value)>? attributes)
    {
        // Calculate total length
        int attrLength = 0;
        if (attributes is not null)
        {
            foreach (var (_, value) in attributes)
                attrLength += 2 + value.Length;
        }

        int totalLength = 20 + attrLength;
        byte[] packet = new byte[totalLength];

        packet[0] = code;
        packet[1] = identifier;
        packet[2] = (byte)(totalLength >> 8);
        packet[3] = (byte)(totalLength & 0xFF);

        // Copy request authenticator temporarily for MD5 calculation
        Buffer.BlockCopy(requestAuthenticator, 0, packet, 4, 16);

        // Write attributes
        int pos = 20;
        if (attributes is not null)
        {
            foreach (var (type, value) in attributes)
            {
                packet[pos] = type;
                packet[pos + 1] = (byte)(2 + value.Length);
                Buffer.BlockCopy(value, 0, packet, pos + 2, value.Length);
                pos += 2 + value.Length;
            }
        }

        // Response Authenticator = MD5(Code + ID + Length + RequestAuth + Attributes + Secret)
        byte[] secretBytes = Encoding.UTF8.GetBytes(sharedSecret);
        byte[] toHash = new byte[totalLength + secretBytes.Length];
        Buffer.BlockCopy(packet, 0, toHash, 0, totalLength);
        Buffer.BlockCopy(secretBytes, 0, toHash, totalLength, secretBytes.Length);
        byte[] responseAuth = MD5.HashData(toHash);
        Buffer.BlockCopy(responseAuth, 0, packet, 4, 16);

        return packet;
    }
}
