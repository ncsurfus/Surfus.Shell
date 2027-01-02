using System.IO;
using System.Text;
using Surfus.Shell.Exceptions;

namespace Surfus.Shell.Tests;

public class NetconfFramingTests
{
    private const int DefaultMax = 1024 * 1024;

    private static async Task<string?> ReadMessageAsync(
        byte[] data,
        NetconfFramingMode mode,
        int maxMessageSize = DefaultMax,
        int readChunkSize = int.MaxValue
    )
    {
        using var stream = new DripStream(data, readChunkSize);
        var reader = new NetconfFramingReader(stream, maxMessageSize);
        return await reader.ReadMessageAsync(mode, CancellationToken.None);
    }

    private static async Task<List<string?>> ReadMessagesAsync(byte[] data, NetconfFramingMode mode, int maxMessageSize = DefaultMax)
    {
        using var stream = new DripStream(data, 3);
        var reader = new NetconfFramingReader(stream, maxMessageSize);
        var messages = new List<string?>();
        while (true)
        {
            var message = await reader.ReadMessageAsync(mode, CancellationToken.None);
            messages.Add(message);
            if (message is null)
                return messages;
        }
    }

    private static string FrameChunked(string[] chunks)
    {
        var builder = new StringBuilder();
        foreach (var chunk in chunks)
        {
            builder.Append('\n').Append('#').Append(chunk.Length).Append('\n').Append(chunk);
        }
        builder.Append("\n##\n");
        return builder.ToString();
    }

    [Fact]
    public async Task EndOfMessage_ReadsMultipleMessagesAndThenNull()
    {
        var messages = await ReadMessagesAsync(Encoding.UTF8.GetBytes("<a/>]]>]]><b/>]]>]]>"), NetconfFramingMode.EndOfMessage);

        Assert.Equal(new string?[] { "<a/>", "<b/>", null }, messages);
    }

    [Fact]
    public async Task EndOfMessage_DelimiterSplitAcrossReads()
    {
        var message = await ReadMessageAsync(Encoding.UTF8.GetBytes("<a/>]]>]]>"), NetconfFramingMode.EndOfMessage, readChunkSize: 1);

        Assert.Equal("<a/>", message);
    }

    [Fact]
    public async Task EndOfMessage_AllowsExactMaximumSize()
    {
        var message = await ReadMessageAsync(Encoding.UTF8.GetBytes("1234]]>]]>"), NetconfFramingMode.EndOfMessage, maxMessageSize: 4);

        Assert.Equal("1234", message);
    }

    [Fact]
    public async Task EndOfMessage_TruncatedMessage_Throws()
    {
        await Assert.ThrowsAsync<NetconfProtocolException>(() =>
            ReadMessageAsync(Encoding.UTF8.GetBytes("<a/>]]>"), NetconfFramingMode.EndOfMessage)
        );
    }

    [Fact]
    public async Task EndOfMessage_ExceedsMaximumSize_Throws()
    {
        await Assert.ThrowsAsync<NetconfProtocolException>(() =>
            ReadMessageAsync(Encoding.UTF8.GetBytes("123456]]>]]>"), NetconfFramingMode.EndOfMessage, maxMessageSize: 5)
        );
    }

    [Fact]
    public async Task EndOfMessage_PartialDelimiterInDataDoesNotEndMessage()
    {
        var message = await ReadMessageAsync(Encoding.UTF8.GetBytes("<a>]]>x]]>]]>"), NetconfFramingMode.EndOfMessage, readChunkSize: 1);

        Assert.Equal("<a>]]>x", message);
    }

    [Theory]
    [InlineData("<a/>]]]>]]>", "<a/>]")]
    [InlineData("<a/>]]]]>]]>", "<a/>]]")]
    public async Task EndOfMessage_OverlappingDelimiterPrefix_IsMatched(string input, string expected)
    {
        var message = await ReadMessageAsync(Encoding.UTF8.GetBytes(input), NetconfFramingMode.EndOfMessage, readChunkSize: 1);

        Assert.Equal(expected, message);
    }

    [Fact]
    public async Task EndOfMessage_InvalidUtf8_Throws()
    {
        var bytes = new byte[] { 0xFF, 0xFE }
            .Concat(Encoding.ASCII.GetBytes("]]>]]>"))
            .ToArray();

        await Assert.ThrowsAsync<NetconfProtocolException>(() => ReadMessageAsync(bytes, NetconfFramingMode.EndOfMessage));
    }

    [Fact]
    public async Task EndOfMessage_EmptyStream_ReturnsNull()
    {
        Assert.Null(await ReadMessageAsync(Array.Empty<byte>(), NetconfFramingMode.EndOfMessage));
    }

    [Fact]
    public async Task Chunked_ReadsMultipleMultiChunkMessagesAndThenNull()
    {
        var first = FrameChunked(["<a/>", "<b/>"]);
        var second = FrameChunked(["<c/>"]);
        var messages = await ReadMessagesAsync(Encoding.UTF8.GetBytes(first + second), NetconfFramingMode.Chunked);

        Assert.Equal(new string?[] { "<a/><b/>", "<c/>", null }, messages);
    }

    [Fact]
    public async Task Chunked_ReadsAcrossSingleByteReads()
    {
        var message = await ReadMessageAsync(
            Encoding.UTF8.GetBytes(FrameChunked(["<hello/>", "tail"])),
            NetconfFramingMode.Chunked,
            readChunkSize: 1
        );

        Assert.Equal("<hello/>tail", message);
    }

    [Fact]
    public async Task Chunked_AllowsExactMaximumSize()
    {
        var message = await ReadMessageAsync(Encoding.UTF8.GetBytes(FrameChunked(["1234"])), NetconfFramingMode.Chunked, maxMessageSize: 4);

        Assert.Equal("1234", message);
    }

    [Theory]
    [InlineData("x")]
    [InlineData("\n##\n")]
    [InlineData("\n#0\nx\n##\n")]
    [InlineData("\n#01\nx\n##\n")]
    [InlineData("\n#2\nx\n##\n")]
    [InlineData("\n#1\nx##\n")]
    [InlineData("\n#2\nxy\n##")]
    [InlineData("\n#1\nx\n#\n")]
    [InlineData("\n#1\nx\n##x")]
    public async Task Chunked_MalformedInput_Throws(string input)
    {
        await Assert.ThrowsAsync<NetconfProtocolException>(() =>
            ReadMessageAsync(Encoding.UTF8.GetBytes(input), NetconfFramingMode.Chunked)
        );
    }

    [Fact]
    public async Task Chunked_ChunkExceedsMaximumSize_Throws()
    {
        await Assert.ThrowsAsync<NetconfProtocolException>(() =>
            ReadMessageAsync(Encoding.UTF8.GetBytes(FrameChunked(["abcdef"])), NetconfFramingMode.Chunked, maxMessageSize: 5)
        );
    }

    [Fact]
    public async Task Chunked_TotalSizeExceedsMaximumSize_Throws()
    {
        await Assert.ThrowsAsync<NetconfProtocolException>(() =>
            ReadMessageAsync(
                Encoding.UTF8.GetBytes(FrameChunked([new string('a', 350), new string('b', 350)])),
                NetconfFramingMode.Chunked,
                maxMessageSize: 600
            )
        );
    }

    [Fact]
    public async Task Chunked_SmallLimitWithFiveChunks_Succeeds()
    {
        var message = await ReadMessageAsync(
            Encoding.UTF8.GetBytes(FrameChunked(["abcd", "efgh", "ijkl", "mnop", "qrst"])),
            NetconfFramingMode.Chunked,
            maxMessageSize: 1024
        );

        Assert.Equal("abcdefghijklmnopqrst", message);
    }

    [Fact]
    public async Task Chunked_MoreOneByteChunksThanLimit_Throws()
    {
        await Assert.ThrowsAsync<NetconfProtocolException>(() =>
            ReadMessageAsync(Encoding.UTF8.GetBytes(FrameChunked(["1", "2", "3", "4", "5"])), NetconfFramingMode.Chunked, maxMessageSize: 4)
        );
    }

    [Fact]
    public async Task Chunked_InvalidUtf8_Throws()
    {
        var bytes = Encoding.ASCII.GetBytes("\n#2\n").Concat(new byte[] { 0xFF, 0xFE }).Concat(Encoding.ASCII.GetBytes("\n##\n")).ToArray();

        await Assert.ThrowsAsync<NetconfProtocolException>(() => ReadMessageAsync(bytes, NetconfFramingMode.Chunked));
    }

    [Fact]
    public async Task Chunked_HugeChunkSize_ThrowsWithoutOverflow()
    {
        await Assert.ThrowsAsync<NetconfProtocolException>(() =>
            ReadMessageAsync(Encoding.UTF8.GetBytes("\n#999999999999999999999999\n"), NetconfFramingMode.Chunked, maxMessageSize: 5)
        );
    }

    [Fact]
    public async Task Chunked_EmptyStream_ReturnsNull()
    {
        Assert.Null(await ReadMessageAsync(Array.Empty<byte>(), NetconfFramingMode.Chunked));
    }

    [Fact]
    public async Task Writer_EndOfMessage_RoundTrips()
    {
        using var stream = new MemoryStream();
        await NetconfFramingWriter.WriteMessageAsync(stream, "<hello/>", NetconfFramingMode.EndOfMessage, CancellationToken.None);
        stream.Position = 0;

        var reader = new NetconfFramingReader(stream, DefaultMax);
        Assert.Equal("<hello/>", await reader.ReadMessageAsync(NetconfFramingMode.EndOfMessage, CancellationToken.None));
        Assert.Equal("]]>]]>", Encoding.UTF8.GetString(stream.ToArray(), "<hello/>".Length, 6));
    }

    [Fact]
    public async Task Writer_EndOfMessage_RejectsDelimiterInMessage()
    {
        using var stream = new MemoryStream();

        await Assert.ThrowsAsync<NetconfProtocolException>(() =>
            NetconfFramingWriter.WriteMessageAsync(stream, "<a>]]>]]></a>", NetconfFramingMode.EndOfMessage, CancellationToken.None)
        );
    }

    [Fact]
    public async Task Writer_Chunked_RoundTripsLargePayloadAcrossChunks()
    {
        var payload = "<data>" + new string('x', 150_000) + "</data>";
        using var stream = new MemoryStream();
        await NetconfFramingWriter.WriteMessageAsync(stream, payload, NetconfFramingMode.Chunked, CancellationToken.None);
        var bytes = stream.ToArray();
        Assert.Contains("\n#65536\n"u8.ToArray(), bytes);
        Assert.True(bytes.Length > payload.Length);
        stream.Position = 0;

        var reader = new NetconfFramingReader(stream, DefaultMax);
        Assert.Equal(payload, await reader.ReadMessageAsync(NetconfFramingMode.Chunked, CancellationToken.None));
    }

    [Fact]
    public async Task Reader_Chunked_ReadsMultiChunkInput()
    {
        using var manual = new DripStream(Encoding.UTF8.GetBytes(FrameChunked(["<a/>", "tail"])), 2);
        var reader = new NetconfFramingReader(manual, DefaultMax);

        Assert.Equal("<a/>tail", await reader.ReadMessageAsync(NetconfFramingMode.Chunked, CancellationToken.None));
    }

    [Fact]
    public void EncodeMessage_ExceedingMaxSize_Throws()
    {
        Assert.Throws<ArgumentException>(() =>
            NetconfFramingWriter.EncodeMessage(new string('x', 10), NetconfFramingMode.EndOfMessage, maxMessageSize: 5)
        );
    }

    [Fact]
    public async Task Writer_RejectsEmptyMessage()
    {
        using var stream = new MemoryStream();
        await Assert.ThrowsAsync<ArgumentException>(() =>
            NetconfFramingWriter.WriteMessageAsync(stream, "", NetconfFramingMode.EndOfMessage, CancellationToken.None)
        );
    }

    private sealed class DripStream : Stream
    {
        private readonly byte[] _data;
        private readonly int _chunkSize;
        private int _position;

        public DripStream(byte[] data, int chunkSize)
        {
            _data = data;
            _chunkSize = chunkSize;
        }

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => _data.Length;
        public override long Position
        {
            get => _position;
            set => throw new NotSupportedException();
        }

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var remaining = _data.Length - _position;
            if (remaining == 0)
                return ValueTask.FromResult(0);
            var count = Math.Min(Math.Min(remaining, buffer.Length), _chunkSize);
            _data.AsSpan(_position, count).CopyTo(buffer.Span);
            _position += count;
            return ValueTask.FromResult(count);
        }

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override void Flush() { }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
