using System.Buffers.Binary;
using System.IO;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using Surfus.Shell.Crypto;
using Surfus.Shell.MessageAuthentication;
using Surfus.Shell.Messages;

namespace Surfus.Shell.Tests;

public class MacSendTests
{
    private static CancellationToken Timeout(int seconds = 5) => new CancellationTokenSource(TimeSpan.FromSeconds(seconds)).Token;

    public static IEnumerable<object[]> MacTypes()
    {
        yield return new object[] { typeof(HmacSha1MacAlgorithm) };
        yield return new object[] { typeof(HmacSha1B96MacAlgorithm) };
        yield return new object[] { typeof(HmacSha256MacAlgorithm) };
        yield return new object[] { typeof(HmacSha256EtmMacAlgorithm) };
        yield return new object[] { typeof(HmacSha512MacAlgorithm) };
        yield return new object[] { typeof(HmacSha512EtmMacAlgorithm) };
    }

    private static byte[] ExpectedHmac(Type macType, byte[] key, byte[] data)
    {
        if (macType == typeof(HmacSha1MacAlgorithm))
        {
            return HMACSHA1.HashData(key, data);
        }
        if (macType == typeof(HmacSha1B96MacAlgorithm))
        {
            return HMACSHA1.HashData(key, data).AsSpan(0, 12).ToArray();
        }
        if (macType == typeof(HmacSha256MacAlgorithm) || macType == typeof(HmacSha256EtmMacAlgorithm))
        {
            return HMACSHA256.HashData(key, data);
        }
        return HMACSHA512.HashData(key, data);
    }

    [Theory]
    [InlineData(0, 12)]
    [InlineData(0, 64)]
    [InlineData(1986, 64)]
    public void SshPacketCreate_ReservesRoomForMacAfterPacket(int payloadLength, int macSize)
    {
        var packet = SshPacket.Create(new ServiceRequest(new string('x', payloadLength)), 7, 8, isEtm: false, macSize);
        try
        {
            Assert.Equal(7u, BinaryPrimitives.ReadUInt32BigEndian(packet.Buffer.AsSpan(0)));
            var packetLength = BinaryPrimitives.ReadUInt32BigEndian(packet.Buffer.AsSpan(4));
            Assert.Equal((int)packetLength + 4, packet.Length);
            Assert.True(packet.Buffer.Length >= packet.Offset + packet.Length + macSize);
            // The MAC is written directly after the packet, without resizing the pooled buffer.
            packet.Buffer.AsSpan(packet.Offset + packet.Length, macSize).Fill(0x5A);
        }
        finally
        {
            packet.Return();
        }
    }

    [Theory]
    [MemberData(nameof(MacTypes))]
    public async Task WriteMessageAsync_MacConnection_WritesPacketAndMacInOneCall(Type macType)
    {
        var stream = new FakeTransportStream(Encoding.ASCII.GetBytes("SSH-2.0-TestServer\r\n"), captureWrites: true);
        await using var client = new SshClient(stream) { HostKeyCallback = TestHostKeys.AcceptAny };
        await Assert.ThrowsAnyAsync<Exception>(() => client.ConnectAsync(Timeout()));
        var transport = AttachFreshTransport(client);

        var mac = (MacAlgorithm)Activator.CreateInstance(macType)!;
        var key = new byte[mac.KeySize];
        Array.Fill(key, (byte)0xAB);
        mac.Initialize(key);
        client.ConnectionInfo.WriteMacAlgorithm = mac;

        var sequence = client.ConnectionInfo.OutboundPacketSequence;
        var writesBefore = transport.Writes!.Count;
        await client.WriteMessageAsync(new ServiceRequest(new string('x', 300)), CancellationToken.None);

        Assert.Equal(writesBefore + 1, transport.Writes!.Count);
        var written = transport.Writes![^1];
        var packetLength = (int)BinaryPrimitives.ReadUInt32BigEndian(written.AsSpan(0));
        Assert.Equal(packetLength + 4 + mac.OutputSize, written.Length);

        var macInput = new byte[4 + written.Length - mac.OutputSize];
        BinaryPrimitives.WriteUInt32BigEndian(macInput.AsSpan(0), sequence);
        written.AsSpan(0, written.Length - mac.OutputSize).CopyTo(macInput.AsSpan(4));
        Assert.Equal(ExpectedHmac(macType, key, macInput), written.AsSpan(written.Length - mac.OutputSize).ToArray());
    }

    [Fact]
    public async Task WriteMessageAsync_NonEtmMac_HashesPlaintextBeforeEncryption()
    {
        var stream = new FakeTransportStream(Encoding.ASCII.GetBytes("SSH-2.0-TestServer\r\n"), captureWrites: true);
        await using var client = new SshClient(stream) { HostKeyCallback = TestHostKeys.AcceptAny };
        await Assert.ThrowsAnyAsync<Exception>(() => client.ConnectAsync(Timeout()));
        var transport = AttachFreshTransport(client);

        var key = new byte[32];
        Array.Fill(key, (byte)0x11);
        var iv = new byte[16];
        Array.Fill(iv, (byte)0x22);
        var encryptor = new AesCtrCryptoAlgorithm(256);
        encryptor.Initialize(iv, key);
        client.ConnectionInfo.WriteCryptoAlgorithm = encryptor;

        var mac = new HmacSha256MacAlgorithm();
        var macKey = new byte[mac.KeySize];
        Array.Fill(macKey, (byte)0xAB);
        mac.Initialize(macKey);
        client.ConnectionInfo.WriteMacAlgorithm = mac;

        var sequence = client.ConnectionInfo.OutboundPacketSequence;
        var writesBefore = transport.Writes!.Count;
        await client.WriteMessageAsync(new ServiceRequest(new string('x', 200)), CancellationToken.None);

        Assert.Equal(writesBefore + 1, transport.Writes!.Count);
        var written = transport.Writes![^1];
        var packetLength = written.Length - mac.OutputSize;
        var ciphertext = written.AsSpan(0, packetLength).ToArray();

        var decryptor = new AesCtrCryptoAlgorithm(256);
        decryptor.Initialize(iv, key);
        decryptor.Decrypt(ciphertext, 0, ciphertext.Length);

        var macInput = new byte[4 + packetLength];
        BinaryPrimitives.WriteUInt32BigEndian(macInput.AsSpan(0), sequence);
        ciphertext.CopyTo(macInput.AsSpan(4));

        Assert.Contains(new string('x', 200), Encoding.ASCII.GetString(ciphertext));
        Assert.DoesNotContain(new string('x', 200), Encoding.ASCII.GetString(written.AsSpan(0, packetLength)));
        Assert.Equal(HMACSHA256.HashData(macKey, macInput), written.AsSpan(packetLength).ToArray());
    }

    [Fact]
    public async Task WriteMessageAsync_EtmMac_HashesCiphertextAfterEncryption()
    {
        var stream = new FakeTransportStream(Encoding.ASCII.GetBytes("SSH-2.0-TestServer\r\n"), captureWrites: true);
        await using var client = new SshClient(stream) { HostKeyCallback = TestHostKeys.AcceptAny };
        await Assert.ThrowsAnyAsync<Exception>(() => client.ConnectAsync(Timeout()));
        var transport = AttachFreshTransport(client);

        var key = new byte[32];
        Array.Fill(key, (byte)0x11);
        var iv = new byte[16];
        Array.Fill(iv, (byte)0x22);
        var encryptor = new AesCtrCryptoAlgorithm(256);
        encryptor.Initialize(iv, key);
        client.ConnectionInfo.WriteCryptoAlgorithm = encryptor;

        var mac = new HmacSha256EtmMacAlgorithm();
        var macKey = new byte[mac.KeySize];
        Array.Fill(macKey, (byte)0xAB);
        mac.Initialize(macKey);
        client.ConnectionInfo.WriteMacAlgorithm = mac;

        var sequence = client.ConnectionInfo.OutboundPacketSequence;
        var writesBefore = transport.Writes!.Count;
        await client.WriteMessageAsync(new ServiceRequest(new string('x', 200)), CancellationToken.None);

        Assert.Equal(writesBefore + 1, transport.Writes!.Count);
        var written = transport.Writes![^1];
        var bodyLength = written.Length - mac.OutputSize - 4;
        var ciphertext = written.AsSpan(4, bodyLength).ToArray();

        var decryptor = new AesCtrCryptoAlgorithm(256);
        decryptor.Initialize(iv, key);
        decryptor.Decrypt(ciphertext, 0, ciphertext.Length);

        var macInput = new byte[4 + 4 + bodyLength];
        BinaryPrimitives.WriteUInt32BigEndian(macInput.AsSpan(0), sequence);
        written.AsSpan(0, 4 + bodyLength).CopyTo(macInput.AsSpan(4));

        Assert.Contains(new string('x', 200), Encoding.ASCII.GetString(ciphertext));
        Assert.DoesNotContain(new string('x', 200), Encoding.ASCII.GetString(written.AsSpan(4, bodyLength)));
        Assert.Equal(HMACSHA256.HashData(macKey, macInput), written.AsSpan(4 + bodyLength).ToArray());
    }

    // Failed connects dispose the transport; these white-box tests still exercise writes over a fresh fake stream.
    private static FakeTransportStream AttachFreshTransport(SshClient client)
    {
        var transport = new FakeTransportStream(Array.Empty<byte>(), captureWrites: true);
        typeof(SshClient)
            .GetField("_stream", BindingFlags.NonPublic | BindingFlags.Instance)!
            .SetValue(client, new TransportReadStream(transport));
        return transport;
    }
}
