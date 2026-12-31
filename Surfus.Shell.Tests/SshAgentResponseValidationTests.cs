using System.IO;
using System.Threading;
using System.Threading.Tasks;
using Surfus.Shell.Exceptions;

namespace Surfus.Shell.Tests;

public class SshAgentResponseValidationTests
{
    private static readonly byte[] TestKeyBlob = BuildBlob(w =>
    {
        WriteString(w, "ssh-ed25519"u8);
        WriteString(w, new byte[32]);
    });

    [Fact]
    public async Task ListKeys_ZeroLengthResponse_ThrowsSshException()
    {
        using var agent = new SshAgentClient(FrameStream(Frame([])));
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));

        await Assert.ThrowsAsync<SshException>(() => agent.ListKeysAsync(cts.Token));
    }

    [Fact]
    public async Task Sign_ZeroLengthResponse_ThrowsSshException()
    {
        using var agent = new SshAgentClient(FrameStream(Frame([])));
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));

        await Assert.ThrowsAsync<SshException>(() => agent.SignAsync(TestKeyBlob, new byte[] { 1, 2, 3 }, cts.Token));
    }

    [Fact]
    public async Task ListKeys_TruncatedKeyTypeInBlob_ThrowsSshException()
    {
        // The key blob declares a 10-byte key type but carries only one byte.
        var malformedBlob = new byte[] { 0x00, 0x00, 0x00, 0x0A, (byte)'s' };
        var response = BuildBlob(w =>
        {
            w.WriteByte(12); // SSH_AGENT_IDENTITIES_ANSWER
            WriteUInt32(w, 1);
            WriteString(w, malformedBlob);
            WriteString(w, ReadOnlySpan<byte>.Empty);
        });
        using var agent = new SshAgentClient(FrameStream(Frame(response)));
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));

        await Assert.ThrowsAsync<SshException>(() => agent.ListKeysAsync(cts.Token));
    }

    [Fact]
    public async Task ListKeys_TruncatedIdentityEntry_ThrowsSshException()
    {
        // Count says one key, then a blob length longer than the remaining bytes.
        var response = new byte[] { 12, 0, 0, 0, 1, 0, 0, 0, 10, 1, 2 };
        using var agent = new SshAgentClient(FrameStream(Frame(response)));
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));

        await Assert.ThrowsAsync<SshException>(() => agent.ListKeysAsync(cts.Token));
    }

    [Fact]
    public async Task ListKeys_TruncatedCount_ThrowsSshException()
    {
        using var agent = new SshAgentClient(FrameStream(Frame(new byte[] { 12, 0, 0 })));
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));

        await Assert.ThrowsAsync<SshException>(() => agent.ListKeysAsync(cts.Token));
    }

    [Fact]
    public async Task Sign_TruncatedSignaturePayload_ThrowsSshException()
    {
        var response = new byte[] { 14, 0, 0, 0, 10, 1, 2 };
        using var agent = new SshAgentClient(FrameStream(Frame(response)));
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));

        await Assert.ThrowsAsync<SshException>(() => agent.SignAsync(TestKeyBlob, new byte[] { 1, 2, 3 }, cts.Token));
    }

    private static byte[] Frame(byte[] payload)
    {
        var framed = new MemoryStream();
        WriteUInt32(framed, (uint)payload.Length);
        framed.Write(payload);
        return framed.ToArray();
    }

    private static Stream FrameStream(byte[] framing)
    {
        var read = new MemoryStream(framing);
        return new DuplexStream(read, new MemoryStream());
    }

    private static byte[] BuildBlob(Action<MemoryStream> write)
    {
        var ms = new MemoryStream();
        write(ms);
        return ms.ToArray();
    }

    private static void WriteString(MemoryStream ms, ReadOnlySpan<byte> data)
    {
        WriteUInt32(ms, (uint)data.Length);
        ms.Write(data);
    }

    private static void WriteUInt32(Stream s, uint value)
    {
        s.WriteByte((byte)(value >> 24));
        s.WriteByte((byte)(value >> 16));
        s.WriteByte((byte)(value >> 8));
        s.WriteByte((byte)value);
    }

    private sealed class DuplexStream(Stream readStream, Stream writeStream) : Stream
    {
        public override bool CanRead => true;
        public override bool CanWrite => true;
        public override bool CanSeek => false;
        public override long Length => throw new NotSupportedException();
        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override int Read(byte[] buffer, int offset, int count) => readStream.Read(buffer, offset, count);

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default) => readStream.ReadAsync(buffer, ct);

        public override void Write(byte[] buffer, int offset, int count) => writeStream.Write(buffer, offset, count);

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken ct = default) =>
            writeStream.WriteAsync(buffer, ct);

        public override Task FlushAsync(CancellationToken ct) => writeStream.FlushAsync(ct);

        public override void Flush() => writeStream.Flush();

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                readStream.Dispose();
                writeStream.Dispose();
            }
            base.Dispose(disposing);
        }
    }
}
