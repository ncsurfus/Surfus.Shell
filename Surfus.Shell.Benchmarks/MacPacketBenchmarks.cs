using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using BenchmarkDotNet.Attributes;
using Surfus.Shell.MessageAuthentication;
using Surfus.Shell.Messages;

namespace Surfus.Shell.Benchmarks;

/// <summary>
/// One ETM packet send and verify with hmac-sha2-256-etm@openssh.com. The write cipher is a
/// no-op so the measured work is the MAC path rather than cipher state.
/// </summary>
[MemoryDiagnoser]
public class MacPacketBenchmarks
{
    private const int MacSize = 32;
    private const int PacketLength = 64;

    private CountingTransportStream _stream = null!;
    private SshClient _client = null!;
    private HmacSha256EtmMacAlgorithm _writeMac = null!;
    private HmacSha256EtmMacAlgorithm _readMac = null!;
    private SshPacket _incoming = null!;
    private ServiceRequest _message = null!;

    [GlobalSetup]
    public void Setup()
    {
        var key = new byte[32];
        Array.Fill(key, (byte)0xAB);

        _writeMac = new HmacSha256EtmMacAlgorithm();
        _writeMac.Initialize(key);
        _readMac = new HmacSha256EtmMacAlgorithm();
        _readMac.Initialize(key);

        _message = new ServiceRequest(new string('x', 1024));

        _stream = new CountingTransportStream(Encoding.ASCII.GetBytes("SSH-2.0-TestServer\r\n"));
        _client = new SshClient(_stream);
        try
        {
            _client.ConnectAsync(new CancellationTokenSource(TimeSpan.FromSeconds(5)).Token).GetAwaiter().GetResult();
        }
        catch
        {
            // A failed connect leaves the transport attached with no-crypto defaults, enough to drive writes.
        }
        _client.ConnectionInfo.WriteMacAlgorithm = _writeMac;

        // Incoming packet: 4-byte sequence prefix, 64 packet bytes, then the valid 32-byte MAC.
        var buffer = new byte[4 + PacketLength + MacSize];
        RandomNumberGenerator.Fill(buffer.AsSpan(4, PacketLength));
        var unsigned = new SshPacket(buffer, packetStart: 4, packetLength: PacketLength);
        _readMac.ComputeHash(0, unsigned).CopyTo(buffer, 4 + PacketLength);
        _incoming = new SshPacket(buffer, packetStart: 4, packetLength: PacketLength);
    }

    [GlobalCleanup]
    public void Cleanup()
    {
        // One transport WriteAsync is one write syscall on a real socket stream.
        _stream.Reset();
        _client.WriteMessageAsync(_message, CancellationToken.None).GetAwaiter().GetResult();
        Console.WriteLine($"Writes per ETM packet: {_stream.WriteCount}");
        _client.DisposeAsync().AsTask().GetAwaiter().GetResult();
    }

    [Benchmark]
    public bool VerifyEtmPacket() => _readMac.VerifyMac(0, _incoming);

    [Benchmark]
    public Task SendEtmPacket()
    {
        _stream.Reset();
        return _client.WriteMessageAsync(_message, CancellationToken.None);
    }

    private sealed class CountingTransportStream : Stream
    {
        private readonly byte[] _incoming;
        private int _position;

        public CountingTransportStream(byte[] incoming)
        {
            _incoming = incoming;
        }

        public int WriteCount { get; private set; }

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public void Reset() => WriteCount = 0;

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (_position >= _incoming.Length)
            {
                return ValueTask.FromResult(0);
            }
            var count = Math.Min(buffer.Length, _incoming.Length - _position);
            _incoming.AsSpan(_position, count).CopyTo(buffer.Span);
            _position += count;
            return ValueTask.FromResult(count);
        }

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            WriteCount++;
            return ValueTask.CompletedTask;
        }

        public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;

        public override void Flush() { }

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();
    }
}
