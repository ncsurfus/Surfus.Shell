using System;
using System.Buffers.Binary;
using System.IO;
using System.Reflection;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using BenchmarkDotNet.Attributes;
using Surfus.Shell.Crypto;

namespace Surfus.Shell.Benchmarks;

[MemoryDiagnoser]
public class AesGcmBenchmarks
{
    private const int BlockSize = 16;
    private const int TagSize = 16;

    private AesGcmCryptoAlgorithm _crypto = null!;
    private byte[] _nonce = null!;
    private byte[] _initialNonce = null!;
    private MemoryStream _stream1KB = null!;
    private MemoryStream _stream32KB = null!;

    [GlobalSetup]
    public void Setup()
    {
        var key = new byte[32];
        var iv = new byte[12];
        RandomNumberGenerator.Fill(key);
        RandomNumberGenerator.Fill(iv);
        _initialNonce = iv;

        _crypto = new AesGcmCryptoAlgorithm(256);
        _crypto.Initialize(iv, key);

        // The cipher advances its nonce after each packet. Reset it so each iteration
        // decrypts the same packet with its original nonce.
        var nonceField = typeof(AesGcmCryptoAlgorithm).GetField("_nonce", BindingFlags.NonPublic | BindingFlags.Instance)!;
        _nonce = (byte[])nonceField.GetValue(_crypto)!;

        _stream1KB = new MemoryStream(EncryptPacket(key, iv, 1024));
        _stream32KB = new MemoryStream(EncryptPacket(key, iv, 32 * 1024));
    }

    [GlobalCleanup]
    public void Cleanup() => _crypto.Dispose();

    private static byte[] EncryptPacket(byte[] key, byte[] iv, int payloadLength)
    {
        using var sender = new AesGcmCryptoAlgorithm(256);
        sender.Initialize(iv, key);
        var paddingLength = (BlockSize - ((1 + payloadLength) % BlockSize)) % BlockSize;
        if (paddingLength < 4)
        {
            paddingLength += BlockSize;
        }
        var packetSize = 1 + payloadLength + paddingLength;
        var wire = new byte[4 + packetSize + TagSize];
        BinaryPrimitives.WriteUInt32BigEndian(wire.AsSpan(0), (uint)packetSize);
        wire[4] = (byte)paddingLength;
        RandomNumberGenerator.Fill(wire.AsSpan(5, payloadLength));
        sender.Encrypt(wire, 0, 4 + packetSize);
        return wire;
    }

    [Benchmark]
    public Task Receive_1KB() => ReceiveAsync(_stream1KB);

    [Benchmark]
    public Task Receive_32KB() => ReceiveAsync(_stream32KB);

    private async Task ReceiveAsync(MemoryStream stream)
    {
        stream.Position = 0;
        _initialNonce.CopyTo(_nonce, 0);
        var packet = await _crypto.ReadPacketAsync(stream, 0, 0, false, CancellationToken.None);
        packet.Return();
    }
}
