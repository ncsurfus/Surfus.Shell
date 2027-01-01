using System.Buffers;
using System.Buffers.Binary;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Surfus.Shell.Crypto;
using Surfus.Shell.Exceptions;

namespace Surfus.Shell.Tests;

public class AesGcmReceiveTests
{
    private const int PaddingLength = 4;
    private const int TagSize = 16;

    private static (byte[] Key, byte[] Iv) CreateCredentials()
    {
        var key = new byte[32];
        var iv = new byte[12];
        RandomNumberGenerator.Fill(key);
        RandomNumberGenerator.Fill(iv);
        return (key, iv);
    }

    private static AesGcmCryptoAlgorithm CreateCrypto(byte[] key, byte[] iv)
    {
        var crypto = new AesGcmCryptoAlgorithm(256);
        crypto.Initialize(iv, key);
        return crypto;
    }

    // Builds the wire bytes of a GCM packet: [4-byte length (AAD)][ciphertext][16-byte tag].
    private static (byte[] Wire, byte[] Body) BuildEncryptedPacket(AesGcmCryptoAlgorithm sender, int payloadLength)
    {
        var packetSize = 1 + payloadLength + PaddingLength;
        var body = new byte[packetSize];
        body[0] = PaddingLength;
        for (var i = 0; i < payloadLength; i++)
        {
            body[1 + i] = (byte)((i * 31) % 251);
        }

        var wire = new byte[4 + packetSize + TagSize];
        BinaryPrimitives.WriteUInt32BigEndian(wire.AsSpan(0), (uint)packetSize);
        body.CopyTo(wire.AsSpan(4));
        sender.Encrypt(wire, 0, 4 + packetSize);
        return (wire, body);
    }

    [Fact]
    public async Task ReadPacketAsync_DecryptsGcmPacketInPlace()
    {
        const int payloadLength = 200;
        var (key, iv) = CreateCredentials();
        using var sender = CreateCrypto(key, iv);
        using var receiver = CreateCrypto(key, iv);
        var (wire, body) = BuildEncryptedPacket(sender, payloadLength);
        var stream = new RecordingStream(wire);

        var packet = await receiver.ReadPacketAsync(stream, 7, 0, false, CancellationToken.None);
        try
        {
            // The packet returned is the rented array the ciphertext was read into.
            Assert.NotEmpty(stream.ReadArrays);
            Assert.Same(stream.ReadArrays[^1], packet.Buffer);

            Assert.Equal(4, packet.Offset);
            Assert.Equal(4 + body.Length, packet.Length);
            Assert.Equal(7u, BinaryPrimitives.ReadUInt32BigEndian(packet.Buffer.AsSpan(0)));
            Assert.Equal((uint)body.Length, BinaryPrimitives.ReadUInt32BigEndian(packet.Buffer.AsSpan(4)));
            Assert.Equal(body, packet.Buffer.AsSpan(8, body.Length).ToArray());
            Assert.Equal(body.AsSpan(1, payloadLength).ToArray(), packet.Reader.Bytes.ToArray());
        }
        finally
        {
            packet.Return();
        }
    }

    [Fact]
    public async Task ReadPacketAsync_TamperedTag_ThrowsAndReturnsRentedBufferOnce()
    {
        const int payloadLength = 20000;
        var (key, iv) = CreateCredentials();
        using var sender = CreateCrypto(key, iv);
        using var receiver = CreateCrypto(key, iv);
        var (wire, _) = BuildEncryptedPacket(sender, payloadLength);
        wire[^1] ^= 0xFF;

        var ex = await Assert.ThrowsAsync<SshException>(() =>
            receiver.ReadPacketAsync(new MemoryStream(wire), 0, 0, false, CancellationToken.None)
        );
        Assert.Contains("authentication", ex.Message, StringComparison.OrdinalIgnoreCase);

        // A leaked buffer would force the next failed decrypt to allocate a fresh 32 KB pool array.
        using var secondReceiver = CreateCrypto(key, iv);
        var before = GC.GetAllocatedBytesForCurrentThread();
        await Assert.ThrowsAsync<SshException>(() =>
            secondReceiver.ReadPacketAsync(new MemoryStream(wire), 0, 0, false, CancellationToken.None)
        );
        var allocated = GC.GetAllocatedBytesForCurrentThread() - before;
        Assert.True(allocated < 16 * 1024, $"Rented buffer was not returned to the pool: {allocated} bytes allocated.");

        // Returning the same array twice would leave duplicate entries in the pool.
        var bufferSize = 4 + 4 + (1 + payloadLength + PaddingLength) + TagSize;
        var rented = new byte[16][];
        for (var i = 0; i < rented.Length; i++)
        {
            rented[i] = ArrayPool<byte>.Shared.Rent(bufferSize);
        }

        try
        {
            Assert.Equal(rented.Length, rented.Distinct().Count());
        }
        finally
        {
            foreach (var buffer in rented)
            {
                ArrayPool<byte>.Shared.Return(buffer);
            }
        }
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(5)]
    public async Task ReadPacketAsync_PacketLengthBelowMinimum_ThrowsSshException(int packetSize)
    {
        var (key, iv) = CreateCredentials();
        using var sender = CreateCrypto(key, iv);
        using var receiver = CreateCrypto(key, iv);
        var body = new byte[packetSize];
        if (packetSize > 0)
        {
            body[0] = 4;
        }
        var wire = new byte[4 + packetSize + TagSize];
        BinaryPrimitives.WriteUInt32BigEndian(wire.AsSpan(0), (uint)packetSize);
        body.CopyTo(wire.AsSpan(4));
        sender.Encrypt(wire, 0, 4 + packetSize);

        var ex = await Assert.ThrowsAsync<SshException>(() =>
            receiver.ReadPacketAsync(new MemoryStream(wire), 0, 0, false, CancellationToken.None)
        );
        Assert.Contains("malformed", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    private sealed class RecordingStream : MemoryStream
    {
        public RecordingStream(byte[] wire)
            : base(wire) { }

        public List<byte[]> ReadArrays { get; } = [];

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (MemoryMarshal.TryGetArray((ReadOnlyMemory<byte>)buffer, out var segment) && segment.Array is not null)
            {
                ReadArrays.Add(segment.Array);
            }

            return base.ReadAsync(buffer, cancellationToken);
        }
    }
}
