using System.Buffers.Binary;
using System.Text;
using Surfus.Shell;
using Surfus.Shell.Exceptions;

namespace Surfus.Shell.Tests;

public class Socks5HandshakeTests
{
    [Fact]
    public async Task Negotiate_SelectsNoAuth_WithSplitReadsAndSingleByteReads()
    {
        using var stream = new FakeTransportStream(new byte[] { 5, 2, 2, 0 }, captureWrites: true)
        {
            MaxReadChunk = 1,
        };

        Assert.True(await Socks5Handshake.NegotiateAsync(stream, CancellationToken.None));
        Assert.Equal(new byte[] { 5, 0 }, FlattenWrites(stream));
    }

    [Fact]
    public async Task Negotiate_NoAcceptableMethods_RepliesNoAuthAndCloses()
    {
        using var stream = new FakeTransportStream(new byte[] { 5, 1, 2 }, captureWrites: true)
        {
            MaxReadChunk = 1,
        };

        Assert.False(await Socks5Handshake.NegotiateAsync(stream, CancellationToken.None));
        Assert.Equal(new byte[] { 5, 0xFF }, FlattenWrites(stream));
    }

    [Fact]
    public async Task Negotiate_UnsupportedVersion_ClosesWithoutReply()
    {
        using var stream = new FakeTransportStream(new byte[] { 4, 1, 0 }, captureWrites: true)
        {
            MaxReadChunk = 1,
        };

        Assert.False(await Socks5Handshake.NegotiateAsync(stream, CancellationToken.None));
        Assert.Empty(FlattenWrites(stream));
    }

    [Fact]
    public async Task Negotiate_TruncatedGreeting_ThrowsEndOfStream()
    {
        using var stream = new FakeTransportStream(new byte[] { 5, 1 }, captureWrites: true)
        {
            MaxReadChunk = 1,
        };

        await Assert.ThrowsAsync<EndOfStreamException>(() =>
            Socks5Handshake.NegotiateAsync(stream, CancellationToken.None)
        );
        Assert.Empty(FlattenWrites(stream));
    }

    [Fact]
    public async Task ReadRequest_IPv4Destination_WithSplitReads()
    {
        using var stream = new FakeTransportStream(
            new byte[] { 5, 1, 0, 1, 127, 0, 0, 1, 0x1F, 0x90 },
            captureWrites: true
        )
        {
            MaxReadChunk = 1,
        };

        var result = await Socks5Handshake.ReadRequestAsync(stream, CancellationToken.None);

        Assert.Equal(Socks5RequestAction.Forward, result.Action);
        Assert.Equal("127.0.0.1", result.Destination.Host);
        Assert.Equal((uint)8080, result.Destination.Port);
    }

    [Fact]
    public async Task ReadRequest_IPv6Destination_FormatsCanonicalAddress()
    {
        var request = new byte[22];
        request[0] = 5;
        request[1] = 1;
        request[3] = 4;
        request[4 + 15] = 1; // ::1
        BinaryPrimitives.WriteUInt16BigEndian(request.AsSpan(20), 443);
        using var stream = new FakeTransportStream(request, captureWrites: true) { MaxReadChunk = 1 };

        var result = await Socks5Handshake.ReadRequestAsync(stream, CancellationToken.None);

        Assert.Equal(Socks5RequestAction.Forward, result.Action);
        Assert.Equal("::1", result.Destination.Host);
        Assert.Equal((uint)443, result.Destination.Port);
    }

    [Fact]
    public async Task ReadRequest_DomainDestination_PreservesHostNameForRemoteResolution()
    {
        var host = Encoding.ASCII.GetBytes("db.internal");
        var request = new byte[5 + host.Length + 2];
        request[0] = 5;
        request[1] = 1;
        request[3] = 3;
        request[4] = (byte)host.Length;
        host.CopyTo(request, 5);
        BinaryPrimitives.WriteUInt16BigEndian(request.AsSpan(5 + host.Length), 5432);
        using var stream = new FakeTransportStream(request, captureWrites: true) { MaxReadChunk = 1 };

        var result = await Socks5Handshake.ReadRequestAsync(stream, CancellationToken.None);

        Assert.Equal(Socks5RequestAction.Forward, result.Action);
        Assert.Equal("db.internal", result.Destination.Host);
        Assert.Equal((uint)5432, result.Destination.Port);
    }

    [Theory]
    [InlineData((byte)0)]
    [InlineData((byte)2)]
    [InlineData((byte)3)]
    public async Task ReadRequest_UnsupportedCommand_RepliesCommandNotSupported(byte command)
    {
        using var stream = new FakeTransportStream(
            new byte[] { 5, command, 0, 1, 127, 0, 0, 1, 0, 80 },
            captureWrites: true
        );

        var result = await Socks5Handshake.ReadRequestAsync(stream, CancellationToken.None);

        Assert.Equal(Socks5RequestAction.Reply, result.Action);
        Assert.Equal(Socks5Handshake.ReplyCommandNotSupported, result.ReplyCode);
    }

    [Theory]
    [InlineData((byte)0)]
    [InlineData((byte)2)]
    [InlineData((byte)5)]
    [InlineData((byte)255)]
    public async Task ReadRequest_UnsupportedAddressType_RepliesAddressTypeNotSupported(byte addressType)
    {
        using var stream = new FakeTransportStream(
            new byte[] { 5, 1, 0, addressType, 1, 2, 3, 4, 0, 80 },
            captureWrites: true
        );

        var result = await Socks5Handshake.ReadRequestAsync(stream, CancellationToken.None);

        Assert.Equal(Socks5RequestAction.Reply, result.Action);
        Assert.Equal(Socks5Handshake.ReplyAddressTypeNotSupported, result.ReplyCode);
    }

    [Fact]
    public async Task ReadRequest_WrongVersion_ClosesWithoutReply()
    {
        using var stream = new FakeTransportStream(new byte[] { 4, 1, 0, 1, 127, 0, 0, 1, 0, 80 });

        var result = await Socks5Handshake.ReadRequestAsync(stream, CancellationToken.None);

        Assert.Equal(Socks5RequestAction.Close, result.Action);
    }

    [Fact]
    public async Task ReadRequest_NonZeroReservedByte_RepliesGeneralFailure()
    {
        using var stream = new FakeTransportStream(new byte[] { 5, 1, 1, 1, 127, 0, 0, 1, 0, 80 });

        var result = await Socks5Handshake.ReadRequestAsync(stream, CancellationToken.None);

        Assert.Equal(Socks5RequestAction.Reply, result.Action);
        Assert.Equal(Socks5Handshake.ReplyGeneralFailure, result.ReplyCode);
    }

    [Fact]
    public async Task ReadRequest_ZeroPort_RepliesGeneralFailure()
    {
        using var stream = new FakeTransportStream(new byte[] { 5, 1, 0, 1, 127, 0, 0, 1, 0, 0 });

        var result = await Socks5Handshake.ReadRequestAsync(stream, CancellationToken.None);

        Assert.Equal(Socks5RequestAction.Reply, result.Action);
        Assert.Equal(Socks5Handshake.ReplyGeneralFailure, result.ReplyCode);
    }

    [Fact]
    public async Task ReadRequest_ZeroLengthDomain_RepliesGeneralFailure()
    {
        using var stream = new FakeTransportStream(new byte[] { 5, 1, 0, 3, 0, 0, 80 });

        var result = await Socks5Handshake.ReadRequestAsync(stream, CancellationToken.None);

        Assert.Equal(Socks5RequestAction.Reply, result.Action);
        Assert.Equal(Socks5Handshake.ReplyGeneralFailure, result.ReplyCode);
    }

    [Fact]
    public async Task ReadRequest_InvalidUtf8Domain_RepliesGeneralFailure()
    {
        using var stream = new FakeTransportStream(
            new byte[] { 5, 1, 0, 3, 2, 0xFF, 0xFE, 0, 80 }
        );

        var result = await Socks5Handshake.ReadRequestAsync(stream, CancellationToken.None);

        Assert.Equal(Socks5RequestAction.Reply, result.Action);
        Assert.Equal(Socks5Handshake.ReplyGeneralFailure, result.ReplyCode);
    }

    [Fact]
    public async Task ReadRequest_ControlCharacterDomain_RepliesGeneralFailure()
    {
        using var stream = new FakeTransportStream(
            new byte[] { 5, 1, 0, 3, 3, (byte)'a', 0x00, (byte)'b', 0, 80 }
        );

        var result = await Socks5Handshake.ReadRequestAsync(stream, CancellationToken.None);

        Assert.Equal(Socks5RequestAction.Reply, result.Action);
        Assert.Equal(Socks5Handshake.ReplyGeneralFailure, result.ReplyCode);
    }

    [Theory]
    [InlineData(new byte[] { 5, 1, 0 })]
    [InlineData(new byte[] { 5, 2, 0, 1, 127, 0, 0 })]
    [InlineData(new byte[] { 5, 1, 0, 1, 127, 0, 0 })]
    [InlineData(new byte[] { 5, 1, 0, 3, 0 })]
    [InlineData(new byte[] { 5, 1, 0, 3, 5, (byte)'a' })]
    [InlineData(new byte[] { 5, 1, 0, 4, 0, 0, 0, 0 })]
    public async Task ReadRequest_TruncatedRequest_ThrowsEndOfStream(byte[] bytes)
    {
        using var stream = new FakeTransportStream(bytes, captureWrites: true) { MaxReadChunk = 1 };

        await Assert.ThrowsAsync<EndOfStreamException>(() =>
            Socks5Handshake.ReadRequestAsync(stream, CancellationToken.None)
        );
        Assert.Empty(FlattenWrites(stream));
    }

    [Theory]
    [InlineData(Socks5Handshake.ReplySucceeded)]
    [InlineData(Socks5Handshake.ReplyGeneralFailure)]
    [InlineData(Socks5Handshake.ReplyConnectionNotAllowed)]
    [InlineData(Socks5Handshake.ReplyCommandNotSupported)]
    [InlineData(Socks5Handshake.ReplyAddressTypeNotSupported)]
    public async Task SendReply_WritesFixedLengthSocks5Reply(byte replyCode)
    {
        using var stream = new FakeTransportStream(Array.Empty<byte>(), captureWrites: true);

        await Socks5Handshake.SendReplyAsync(stream, replyCode, CancellationToken.None);

        Assert.Equal(
            new byte[] { 5, replyCode, 0, 1, 0, 0, 0, 0, 0, 0 },
            FlattenWrites(stream)
        );
    }

    [Theory]
    [InlineData(1u, Socks5Handshake.ReplyConnectionNotAllowed)]
    [InlineData(2u, Socks5Handshake.ReplyGeneralFailure)]
    [InlineData(3u, Socks5Handshake.ReplyCommandNotSupported)]
    [InlineData(4u, Socks5Handshake.ReplyGeneralFailure)]
    [InlineData(99u, Socks5Handshake.ReplyGeneralFailure)]
    public Task MapChannelOpenFailure_MapsSshReasonCodes(uint reasonCode, byte expectedReply)
    {
        Assert.Equal(expectedReply, Socks5Handshake.MapChannelOpenFailure(new SshException("refused", reasonCode)));
        Assert.Equal(
            Socks5Handshake.ReplyGeneralFailure,
            Socks5Handshake.MapChannelOpenFailure(new SshException("refused"))
        );
        Assert.Equal(
            Socks5Handshake.ReplyGeneralFailure,
            Socks5Handshake.MapChannelOpenFailure(new InvalidOperationException("other"))
        );
        return Task.CompletedTask;
    }

    private static byte[] FlattenWrites(FakeTransportStream stream) =>
        stream.Writes?.SelectMany(chunk => chunk).ToArray() ?? Array.Empty<byte>();
}
