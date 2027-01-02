using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Surfus.Shell.Authentication;
using Surfus.Shell.Crypto;
using Surfus.Shell.Exceptions;
using Surfus.Shell.Messages;
using Surfus.Shell.MessageViews.Channel;
using Surfus.Shell.MessageViews.UserAuth;

namespace Surfus.Shell.Tests;

public class WireParsingBoundsRegressionTests
{
    [Fact]
    public async Task KeyboardInteractive_ZeroPromptInfoRequestLoop_ThrowsAuthenticationException()
    {
        var auth = new SshAuthentication(() => new byte[32]) { OnSend = (_, _) => Task.CompletedTask };
        var callbacks = 0;
        var method = new KeyboardInteractiveAuth(
            (KeyboardInteractiveResponseHandler)(
                (_, _) =>
                {
                    callbacks++;
                    return Task.FromResult("answer");
                }
            )
        );

        var task = auth.LoginAsync("user", method, CancellationToken.None);
        await auth.ProcessMessageAsync(FakeMessage(MessageType.SSH_MSG_SERVICE_ACCEPT, ReadOnlySpan<byte>.Empty));

        var zeroPromptPayload = BuildInfoRequestPayload(promptCount: 0);
        for (var i = 0; i < 30; i++)
        {
            await auth.ProcessMessageAsync(FakeMessage(MessageType.SSH_MSG_USERAUTH_INFO_REQUEST, zeroPromptPayload));
        }

        await Assert.ThrowsAsync<SshAuthenticationException>(() => task.WaitAsync(TimeSpan.FromSeconds(2)));
        Assert.Equal(0, callbacks);
    }

    [Fact]
    public async Task KeyboardInteractive_MultiRoundPromptsWithinBound_Succeeds()
    {
        var auth = new SshAuthentication(() => new byte[32]) { OnSend = (_, _) => Task.CompletedTask };
        var callbacks = 0;
        var method = new KeyboardInteractiveAuth(
            (KeyboardInteractiveResponseHandler)(
                (_, _) =>
                {
                    callbacks++;
                    return Task.FromResult("answer");
                }
            )
        );

        var task = auth.LoginAsync("user", method, CancellationToken.None);
        await auth.ProcessMessageAsync(FakeMessage(MessageType.SSH_MSG_SERVICE_ACCEPT, ReadOnlySpan<byte>.Empty));
        for (var round = 0; round < 3; round++)
        {
            await auth.ProcessMessageAsync(FakeMessage(MessageType.SSH_MSG_USERAUTH_INFO_REQUEST, BuildInfoRequestPayload(promptCount: 1)));
        }
        await auth.ProcessMessageAsync(FakeMessage(MessageType.SSH_MSG_USERAUTH_SUCCESS, ReadOnlySpan<byte>.Empty));

        await task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(3, callbacks);
    }

    [Fact]
    public async Task KeyboardInteractive_CancelledToken_StopsPromptLoop()
    {
        using var cts = new CancellationTokenSource();
        var auth = new SshAuthentication(() => new byte[32]) { OnSend = (_, _) => Task.CompletedTask };
        var method = new KeyboardInteractiveAuth((KeyboardInteractiveResponseHandler)((p, ct) => Task.FromResult("answer")));
        var task = auth.LoginAsync("user", method, cts.Token);

        await auth.ProcessMessageAsync(FakeMessage(MessageType.SSH_MSG_SERVICE_ACCEPT, ReadOnlySpan<byte>.Empty));
        cts.Cancel();
        for (var i = 0; i < 5; i++)
        {
            await auth.ProcessMessageAsync(FakeMessage(MessageType.SSH_MSG_USERAUTH_INFO_REQUEST, BuildInfoRequestPayload(promptCount: 0)));
        }

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => task.WaitAsync(TimeSpan.FromSeconds(2)));
    }

    [Fact]
    public void SpanReader_TruncatedReads_ThrowSshException()
    {
        Assert.Throws<SshException>(() =>
        {
            var r = new SpanReader(ReadOnlySpan<byte>.Empty);
            r.ReadByte();
        });
        Assert.Throws<SshException>(() =>
        {
            var r = new SpanReader(new byte[] { 1, 2, 3 });
            r.ReadUInt32();
        });
        Assert.Throws<SshException>(() =>
        {
            var r = new SpanReader(new byte[] { 0, 0, 0, 50, 1, 2 });
            r.ReadBinaryString();
        });
        Assert.Throws<SshException>(() =>
        {
            var r = new SpanReader(new byte[] { 0xFF, 0xFF, 0xFF, 0xFF });
            r.ReadUtf8String();
        });
        Assert.Throws<SshException>(() =>
        {
            var r = new SpanReader(new byte[] { 0x80, 0, 0, 0 });
            r.ReadNameList();
        });
        Assert.Throws<SshException>(() =>
        {
            var r = new SpanReader(new byte[] { 1 });
            r.ReadBytes(-1);
        });
        Assert.Throws<SshException>(() =>
        {
            var r = new SpanReader(new byte[] { 1 });
            r.Skip(5);
        });
    }

    [Fact]
    public async Task Authentication_MalformedInfoRequest_FallsBackToNextMethod()
    {
        var auth = new SshAuthentication(() => new byte[32]) { OnSend = (_, _) => Task.CompletedTask };
        var methods = new List<IAuthMethod>
        {
            new KeyboardInteractiveAuth((KeyboardInteractiveResponseHandler)((p, ct) => Task.FromResult("answer"))),
            new PasswordAuth("fallback-password"),
        };

        var task = auth.LoginAsync("user", methods, CancellationToken.None);
        await auth.ProcessMessageAsync(FakeMessage(MessageType.SSH_MSG_SERVICE_ACCEPT, ReadOnlySpan<byte>.Empty));
        await auth.ProcessMessageAsync(FakeMessage(MessageType.SSH_MSG_USERAUTH_INFO_REQUEST, new byte[] { 0, 0, 0, 50, 1, 2 }));
        await auth.ProcessMessageAsync(FakeMessage(MessageType.SSH_MSG_USERAUTH_SUCCESS, ReadOnlySpan<byte>.Empty));

        await task.WaitAsync(TimeSpan.FromSeconds(5));
    }

    [Fact]
    public async Task Authentication_MalformedInfoRequestLastMethod_ThrowsSshExceptionNotBcl()
    {
        var auth = new SshAuthentication(() => new byte[32]) { OnSend = (_, _) => Task.CompletedTask };
        var method = new KeyboardInteractiveAuth((KeyboardInteractiveResponseHandler)((p, ct) => Task.FromResult("answer")));
        var task = auth.LoginAsync("user", method, CancellationToken.None);

        await auth.ProcessMessageAsync(FakeMessage(MessageType.SSH_MSG_SERVICE_ACCEPT, ReadOnlySpan<byte>.Empty));
        await auth.ProcessMessageAsync(FakeMessage(MessageType.SSH_MSG_USERAUTH_INFO_REQUEST, new byte[] { 0, 0, 0, 50, 1, 2 }));

        await Assert.ThrowsAsync<SshException>(() => task.WaitAsync(TimeSpan.FromSeconds(5)));
    }

    [Fact]
    public async Task Authentication_TruncatedBanner_SkippedWithoutBclException()
    {
        var auth = new SshAuthentication(() => new byte[32]) { OnSend = (_, _) => Task.CompletedTask };
        var task = auth.LoginAsync("user", new PasswordAuth("pass"), CancellationToken.None);

        await auth.ProcessMessageAsync(FakeMessage(MessageType.SSH_MSG_SERVICE_ACCEPT, ReadOnlySpan<byte>.Empty));
        await auth.ProcessMessageAsync(FakeMessage(MessageType.SSH_MSG_USERAUTH_BANNER, new byte[] { 0, 0, 0, 50, 0x41 }));
        await auth.ProcessMessageAsync(FakeMessage(MessageType.SSH_MSG_USERAUTH_SUCCESS, ReadOnlySpan<byte>.Empty));

        await task.WaitAsync(TimeSpan.FromSeconds(5));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    public void ChannelRequestView_ExitStatusShortData_ThrowsSshException(int dataLength)
    {
        var payload = new byte[4 + 4 + 11 + 1 + dataLength];
        payload[7] = 11;
        "exit-status"u8.CopyTo(payload.AsSpan(8));
        Assert.Throws<SshException>(() => new ChannelRequestView(payload).ExitStatus);
    }

    [Fact]
    public void ByteReader_OverflowAndNegativeLengths_ThrowSshException()
    {
        Assert.Throws<SshException>(() =>
        {
            var r = new ByteReader(new byte[] { 0x7F, 0xFF, 0xFF, 0xFF });
            r.ReadBinaryString();
        });
        Assert.Throws<SshException>(() =>
        {
            var r = new ByteReader(new byte[] { 0x7F, 0xFF, 0xFF, 0xFF });
            r.ReadString();
        });
        Assert.Throws<SshException>(() =>
        {
            var r = new ByteReader(new byte[] { 0x80, 0, 0, 0 });
            r.ReadBigInteger();
        });
        Assert.Throws<SshException>(() =>
        {
            var r = new ByteReader(new byte[] { 0x7F, 0xFF, 0xFF, 0xFF });
            r.ReadBigInteger();
        });
        Assert.Throws<SshException>(() =>
        {
            var r = new ByteReader(new byte[] { 0x80, 0, 0, 0 });
            r.ReadRsaParameter();
        });
        Assert.Throws<SshException>(() =>
        {
            var r = new ByteReader(new byte[] { 0x7F, 0xFF, 0xFF, 0xFF });
            r.ReadRsaParameter();
        });
    }

    [Fact]
    public void ByteReader_ZeroLengthRsaParameter_ReturnsEmptyWithoutReadingPastEnd()
    {
        var reader = new ByteReader(new byte[] { 0, 0, 0, 0 });
        Assert.Empty(reader.ReadRsaParameter());
        Assert.Equal(4, reader.Position);
    }

    [Fact]
    public void SpanReader_RsaParameterLengthEdges_AreHandledConsistently()
    {
        var emptyParam = new SpanReader(new byte[] { 0, 0, 0, 0 });
        Assert.Empty(emptyParam.ReadRsaParameter());
        Assert.Equal(0, emptyParam.Remaining);

        Assert.Throws<SshException>(() =>
        {
            var r = new SpanReader(new byte[] { 0, 0, 0, 2, 0 });
            r.ReadRsaParameter();
        });
        Assert.Throws<SshException>(() =>
        {
            var r = new SpanReader(new byte[] { 0x80, 0, 0, 0 });
            r.ReadRsaParameter();
        });
        Assert.Throws<SshException>(() =>
        {
            var r = new SpanReader(new byte[] { 0x80, 0, 0, 0 });
            r.ReadBigInteger();
        });
    }

    [Fact]
    public void SpanReader_ValidRsaParameter_StripsSingleLeadingZero()
    {
        var reader = new SpanReader(new byte[] { 0, 0, 0, 3, 0, 1, 2 });
        Assert.Equal(new byte[] { 1, 2 }, reader.ReadRsaParameter());
        Assert.Equal(0, reader.Remaining);
    }

    [Fact]
    public void UserAuthFailureView_OversizedLengthDoesNotConsumeBooleanOrCorruptMethods()
    {
        var name = Encoding.ASCII.GetBytes("password");
        var payload = new byte[4 + name.Length + 1];
        BinaryPrimitives.WriteUInt32BigEndian(payload.AsSpan(0), 100);
        name.CopyTo(payload.AsSpan(4));
        payload[^1] = 1;

        var view = new UserAuthFailureView(payload);
        Assert.False(view.PartialSuccess);
        Assert.True(view.AllowedMethods.IsEmpty);
    }

    [Fact]
    public void UserAuthFailureView_OneBytePayloadIsNotPartialSuccess()
    {
        var view = new UserAuthFailureView(new byte[] { 1 });
        Assert.False(view.PartialSuccess);
        Assert.True(view.AllowedMethods.IsEmpty);
    }

    [Fact]
    public void UserAuthFailureView_ValidPayloadParsesMethodsAndPartialSuccess()
    {
        var name = Encoding.ASCII.GetBytes("publickey,password");
        var payload = new byte[4 + name.Length + 1];
        BinaryPrimitives.WriteUInt32BigEndian(payload.AsSpan(0), (uint)name.Length);
        name.CopyTo(payload.AsSpan(4));
        payload[^1] = 1;

        var view = new UserAuthFailureView(payload);
        Assert.True(view.PartialSuccess);
        Assert.Equal("publickey,password", view.AllowedMethods.ToString());
    }

    [Theory]
    [InlineData(2u, 0)]
    [InlineData(0u, 12)]
    [InlineData(7u, 0)]
    public async Task NoCrypto_InvalidPacketLength_RejectsAfterFirstBlockWithoutOverReading(uint packetLength, int hmacSize)
    {
        using var crypto = new NoCrypto();
        var wire = new byte[64];
        BinaryPrimitives.WriteUInt32BigEndian(wire.AsSpan(0), packetLength);
        using var stream = new MemoryStream(wire);

        await Assert.ThrowsAsync<SshException>(() => crypto.ReadPacketAsync(stream, 0, hmacSize, false, CancellationToken.None));
        Assert.Equal(8, stream.Position);
    }

    [Fact]
    public async Task AesCbcNonEtm_UnalignedPacketLength_ThrowsSshBeforeReadingBody()
    {
        using var crypto = new AesCryptoAlgorithm(128, CipherMode.CBC);
        InitializeAes(crypto, out var iv, out var key);
        var firstBlock = new byte[16];
        BinaryPrimitives.WriteUInt32BigEndian(firstBlock.AsSpan(0), 20);
        crypto.Encrypt(firstBlock, 0, firstBlock.Length);

        var wire = new byte[64];
        firstBlock.CopyTo(wire.AsSpan(0));
        using var stream = new MemoryStream(wire);

        await Assert.ThrowsAsync<SshException>(() => crypto.ReadPacketAsync(stream, 0, 0, false, CancellationToken.None));
        Assert.Equal(16, stream.Position);
    }

    [Fact]
    public async Task AesCbcNonEtm_TinyPacketLength_ThrowsSshInsteadOfRawArgumentException()
    {
        using var crypto = new AesCryptoAlgorithm(128, CipherMode.CBC);
        InitializeAes(crypto, out _, out _);
        var firstBlock = new byte[16];
        BinaryPrimitives.WriteUInt32BigEndian(firstBlock.AsSpan(0), 4);
        crypto.Encrypt(firstBlock, 0, firstBlock.Length);

        using var stream = new MemoryStream(firstBlock);
        await Assert.ThrowsAsync<SshException>(() => crypto.ReadPacketAsync(stream, 0, 0, false, CancellationToken.None));
    }

    [Theory]
    [InlineData(0u)]
    [InlineData(4u)]
    [InlineData(20u)]
    public async Task AesCbcEtm_UnalignedOrTinyPacketLength_RejectsBeforeBody(uint packetLength)
    {
        using var crypto = new AesCryptoAlgorithm(128, CipherMode.CBC);
        InitializeAes(crypto, out _, out _);
        var wire = new byte[64];
        BinaryPrimitives.WriteUInt32BigEndian(wire.AsSpan(0), packetLength);
        using var stream = new MemoryStream(wire);

        await Assert.ThrowsAsync<SshException>(() => crypto.ReadPacketAsync(stream, 0, 12, true, CancellationToken.None));
        Assert.Equal(4, stream.Position);
    }

    [Fact]
    public void CryptoServiceProvider_DecryptUnalignedLength_ThrowsSshException()
    {
        using var crypto = new AesCryptoAlgorithm(128, CipherMode.CBC);
        InitializeAes(crypto, out _, out _);
        Assert.Throws<SshException>(() => crypto.Decrypt(new byte[32], 0, 10));
    }

    [Fact]
    public async Task NoCrypto_ValidMinimalAlignedPacket_ReadsPayload()
    {
        // Non-ETM alignment: 4 + packet_length is a multiple of 8; minimum is 16 (packet_length 12).
        var body = new byte[12];
        body[0] = 5;
        body[1] = (byte)MessageType.SSH_MSG_IGNORE;
        body[2] = 0xAA;
        body[3] = 0xBB;
        body[4] = 0xCC;
        body[5] = 0xDD;
        body[6] = 0xEE;

        var wire = new byte[4 + body.Length + 12];
        BinaryPrimitives.WriteUInt32BigEndian(wire.AsSpan(0), (uint)body.Length);
        body.CopyTo(wire.AsSpan(4));

        using var crypto = new NoCrypto();
        using var stream = new MemoryStream(wire);
        var packet = await crypto.ReadPacketAsync(stream, 0, 12, false, CancellationToken.None);
        try
        {
            using var evt = new MessageEvent(packet);
            Assert.Equal(MessageType.SSH_MSG_IGNORE, evt.Type);
            Assert.Equal(new byte[] { 0xAA, 0xBB, 0xCC, 0xDD, 0xEE }, evt.Payload.ToArray());
        }
        finally
        {
            packet.Return();
        }
    }

    [Fact]
    public async Task AesCbcNonEtm_ValidMinimalPacket_RoundTrips()
    {
        using var crypto = new AesCryptoAlgorithm(128, CipherMode.CBC);
        InitializeAes(crypto, out _, out _);

        var plaintext = new byte[16];
        BinaryPrimitives.WriteUInt32BigEndian(plaintext.AsSpan(0), 12);
        plaintext[4] = 9;
        plaintext[5] = (byte)MessageType.SSH_MSG_IGNORE;
        plaintext[6] = 0x42;
        crypto.Encrypt(plaintext, 0, plaintext.Length);

        using var stream = new MemoryStream(plaintext);
        var packet = await crypto.ReadPacketAsync(stream, 0, 0, false, CancellationToken.None);
        try
        {
            using var evt = new MessageEvent(packet);
            Assert.Equal(MessageType.SSH_MSG_IGNORE, evt.Type);
            Assert.Equal(new byte[] { 0x42 }, evt.Payload.ToArray());
        }
        finally
        {
            packet.Return();
        }
    }

    [Fact]
    public async Task AesCbcEtm_ValidBlockAlignedPacket_RoundTrips()
    {
        using var crypto = new AesCryptoAlgorithm(128, CipherMode.CBC);
        InitializeAes(crypto, out _, out _);

        // ETM body excludes the 4-byte plaintext length and must be 16-byte aligned.
        var body = new byte[16];
        body[0] = 13;
        body[1] = (byte)MessageType.SSH_MSG_IGNORE;
        body[2] = 0x77;
        var bodyCipher = (byte[])body.Clone();
        crypto.Encrypt(bodyCipher, 0, bodyCipher.Length);

        var wire = new byte[4 + bodyCipher.Length + 12];
        BinaryPrimitives.WriteUInt32BigEndian(wire.AsSpan(0), (uint)body.Length);
        bodyCipher.CopyTo(wire.AsSpan(4));

        using var stream = new MemoryStream(wire);
        var packet = await crypto.ReadPacketAsync(stream, 0, 12, true, CancellationToken.None);
        try
        {
            crypto.Decrypt(packet.Buffer, packet.Offset + 4, packet.Length - 4);
            using var evt = new MessageEvent(packet);
            Assert.Equal(MessageType.SSH_MSG_IGNORE, evt.Type);
            Assert.Equal(new byte[] { 0x77 }, evt.Payload.ToArray());
        }
        finally
        {
            packet.Return();
        }
    }

    private static void InitializeAes(AesCryptoAlgorithm crypto, out byte[] iv, out byte[] key)
    {
        iv = new byte[16];
        key = new byte[16];
        RandomNumberGenerator.Fill(key);
        RandomNumberGenerator.Fill(iv);
        crypto.Initialize(iv, key);
    }

    private static MessageEvent FakeMessage(MessageType type, ReadOnlySpan<byte> payload)
    {
        var buffer = new byte[6 + payload.Length];
        buffer[5] = (byte)type;
        payload.CopyTo(buffer.AsSpan(6));
        return new MessageEvent(new SshPacket(buffer, packetStart: 0, packetLength: buffer.Length));
    }

    private static byte[] BuildInfoRequestPayload(uint promptCount)
    {
        var payload = new byte[16 + (int)promptCount * 5];
        BinaryPrimitives.WriteUInt32BigEndian(payload.AsSpan(12), promptCount);
        return payload;
    }
}

[Collection("OpenSSH")]
public class WireParsingBoundsLiveOpenSshTests
{
    [Theory]
    [InlineData("hmac-sha2-256")]
    [InlineData("hmac-sha2-256-etm@openssh.com")]
    public async Task OpenSsh_AesCtrAllPacketSizes_ReadCleanly(string mac)
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        await using var server = await OpenSshTestServer.StartAsync(ciphers: "aes128-ctr", macs: mac);
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port)
        {
            HostKeyCallback = server.HostKeyVerifier,
            Algorithms = new SshAlgorithms
            {
                Encryption = SshAlgorithms.DefaultEncryption.Where(d => d.Name == "aes128-ctr").ToArray(),
                Mac = SshAlgorithms.DefaultMac.Where(d => d.Name == mac).ToArray(),
            },
        };
        await client.ConnectAsync(cts.Token);
        var key = new PrivateKeyAuth(File.ReadAllText(server.PrivateKeyPath));
        await client.AuthenticateAsync(Environment.UserName, key, cts.Token);

        for (var size = 1; size <= 80; size++)
        {
            await using var command = await client.CreateCommandAsync(cts.Token);
            await command.StartAsync($"head -c {size} /dev/zero", cts.Token);
            var total = 0;
            var buffer = new byte[1024];
            int read;
            while ((read = await command.StandardOutput.ReadAsync(buffer, cts.Token)) > 0)
            {
                total += read;
            }
            Assert.Equal(size, total);
        }
    }
}
