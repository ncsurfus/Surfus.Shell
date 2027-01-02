using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using Surfus.Shell.Authentication;
using Surfus.Shell.Crypto;
using Surfus.Shell.KeyExchange;
using Surfus.Shell.MessageAuthentication;
using Surfus.Shell.Messages;
using Surfus.Shell.Messages.KeyExchange;

namespace Surfus.Shell.Tests;

public sealed class StrictKexTests
{
    private static CancellationToken Timeout(int seconds = 15) => new CancellationTokenSource(TimeSpan.FromSeconds(seconds)).Token;

    [Fact]
    public void ClientKexInit_AdvertisesStrictKex_WithoutBreakingPayloadSerialization()
    {
        var algorithms = new SshAlgorithms();
        var kexInit = new KexInit(algorithms);

        Assert.Contains("kex-strict-c-v00@openssh.com", kexInit.KexAlgorithms.Names);
        foreach (var name in algorithms.KeyExchangeNames)
        {
            Assert.Contains(name, kexInit.KexAlgorithms.Names);
        }

        var buffer = new byte[kexInit.GetPayloadSize() + 64];
        var writer = new SpanWriter(buffer);
        kexInit.WritePayload(ref writer);
        Assert.Equal(kexInit.GetPayloadSize(), writer.Position);
        Assert.Equal(kexInit.GetSize(), kexInit.Bytes.Length);
    }

    [Fact]
    public void ClientKexInit_RekeyOmitsStrictMarker()
    {
        var algorithms = new SshAlgorithms();
        var kexInit = new KexInit(algorithms, advertiseStrict: false);

        Assert.DoesNotContain("kex-strict-c-v00@openssh.com", kexInit.KexAlgorithms.Names);
        Assert.Equal(algorithms.KeyExchangeNames, kexInit.KexAlgorithms.Names);
    }

    [Theory]
    [InlineData(true, "kex-strict-s-v00@openssh.com,diffie-hellman-group14-sha256", "diffie-hellman-group14-sha256", false)]
    [InlineData(true, "kex-strict-s-v00@openssh.com,diffie-hellman-group14-sha256", "diffie-hellman-group14-sha1", true)]
    [InlineData(false, "kex-strict-s-v00@openssh.com,diffie-hellman-group14-sha256", "diffie-hellman-group14-sha1", false)]
    public void IsKexGuessWrong_SkipsStrictPseudoAlgorithm(bool follows, string serverKex, string negotiated, bool expected)
    {
        var wrong = SshKeyExchanger.IsKexGuessWrong(
            follows,
            Encoding.ASCII.GetBytes(serverKex),
            Encoding.ASCII.GetBytes("rsa-sha2-256"),
            negotiated,
            "rsa-sha2-256"
        );
        Assert.Equal(expected, wrong);
    }

    [Fact]
    public async Task MockServer_StrictKex_ResetsBothSequenceNumbersAtNewKeys()
    {
        await using var harness = new MockKexHarness(advertiseStrict: true);
        await using var client = new SshClient("127.0.0.1", (ushort)harness.Port)
        {
            HostKeyCallback = TestHostKeys.AcceptAny,
            Algorithms = harness.ClientAlgorithms,
        };

        await client.ConnectAsync(Timeout());
        Assert.True(client.ConnectionInfo.StrictKeyExchange);
        await client.WriteMessageAsync(new DummyClientMessage(), Timeout());
        await harness.PostNewKeysRead.Task.WaitAsync(Timeout());

        lock (harness.ReadSequences)
        {
            Assert.Equal(new uint[] { 0 }, harness.ReadSequences.ToArray());
        }
        lock (harness.WriteSequences)
        {
            Assert.Equal(new uint[] { 0 }, harness.WriteSequences.ToArray());
        }
    }

    [Fact]
    public async Task MockServer_NonStrictKex_DoesNotResetSequenceNumbers_AndAcceptsIgnoreDuringKex()
    {
        await using var harness = new MockKexHarness(advertiseStrict: false, injectDuringKex: MessageType.SSH_MSG_IGNORE);
        await using var client = new SshClient("127.0.0.1", (ushort)harness.Port)
        {
            HostKeyCallback = TestHostKeys.AcceptAny,
            Algorithms = harness.ClientAlgorithms,
        };

        await client.ConnectAsync(Timeout());
        Assert.False(client.ConnectionInfo.StrictKeyExchange);
        await client.WriteMessageAsync(new DummyClientMessage(), Timeout());
        await harness.PostNewKeysRead.Task.WaitAsync(Timeout());

        // Inbound seq 0 (KEXINIT), 1 (injected IGNORE), 2 (NEWKEYS), 3 (post-NEWKEYS); outbound continues 2 after NEWKEYS (seq 1).
        lock (harness.ReadSequences)
        {
            Assert.Equal(new uint[] { 3 }, harness.ReadSequences.ToArray());
        }
        lock (harness.WriteSequences)
        {
            Assert.Equal(new uint[] { 2 }, harness.WriteSequences.ToArray());
        }
    }

    [Theory]
    [InlineData(MessageType.SSH_MSG_IGNORE)]
    [InlineData(MessageType.SSH_MSG_DEBUG)]
    [InlineData(MessageType.SSH_MSG_USERAUTH_REQUEST)]
    public async Task MockServer_StrictKex_RejectsNonKexMessageBetweenKexInitAndNewKeys(MessageType injected)
    {
        await using var harness = new MockKexHarness(advertiseStrict: true, injectDuringKex: injected);
        await using var client = new SshClient("127.0.0.1", (ushort)harness.Port)
        {
            HostKeyCallback = TestHostKeys.AcceptAny,
            Algorithms = harness.ClientAlgorithms,
        };

        // Strict rejection tears down transport; ConnectAsync must fail (SshException or stream disposal error).
        await Assert.ThrowsAnyAsync<Exception>(() => client.ConnectAsync(Timeout()));
    }

    [Fact]
    public async Task MockServer_StrictKex_RejectsPacketBeforeKexInit()
    {
        await using var harness = new MockKexHarness(advertiseStrict: true, injectBeforeKexInit: MessageType.SSH_MSG_IGNORE);
        await using var client = new SshClient("127.0.0.1", (ushort)harness.Port)
        {
            HostKeyCallback = TestHostKeys.AcceptAny,
            Algorithms = harness.ClientAlgorithms,
        };

        await Assert.ThrowsAnyAsync<Exception>(() => client.ConnectAsync(Timeout()));
        Assert.False(client.ConnectionInfo.StrictKeyExchange);
        Assert.False(client.IsConnected);
    }

    [Fact]
    public async Task MockServer_NonStrictKex_AcceptsPacketBeforeKexInit()
    {
        await using var harness = new MockKexHarness(advertiseStrict: false, injectBeforeKexInit: MessageType.SSH_MSG_IGNORE);
        await using var client = new SshClient("127.0.0.1", (ushort)harness.Port)
        {
            HostKeyCallback = TestHostKeys.AcceptAny,
            Algorithms = harness.ClientAlgorithms,
        };

        await client.ConnectAsync(Timeout());

        Assert.False(client.ConnectionInfo.StrictKeyExchange);
        Assert.True(client.IsConnected);
    }

    [Fact]
    public async Task MockServer_StrictRekey_AllowsTransportTrafficAndResetsSequencesWithoutMarker()
    {
        await using var harness = new MockKexHarness(
            advertiseStrict: true,
            rekey: new MockRekeyOptions(false, MessageType.SSH_MSG_IGNORE, MessageType.SSH_MSG_DEBUG)
        );
        await using var client = new SshClient("127.0.0.1", (ushort)harness.Port)
        {
            HostKeyCallback = TestHostKeys.AcceptAny,
            Algorithms = harness.ClientAlgorithms,
        };

        await client.ConnectAsync(Timeout());
        Assert.True(client.ConnectionInfo.StrictKeyExchange);
        await client.WriteMessageAsync(new DummyClientMessage(), Timeout());
        await harness.ReadyForRekey.Task.WaitAsync(Timeout());
        harness.TriggerRekey.TrySetResult();
        await harness.WaitForReadCountAsync(6).WaitAsync(Timeout());

        Assert.True(client.ConnectionInfo.StrictKeyExchange);
        await client.WriteMessageAsync(new DummyClientMessage(), Timeout());

        lock (harness.ReadSequences)
        {
            Assert.Equal(new uint[] { 0, 1, 2, 3, 4, 0 }, harness.ReadSequences.ToArray());
        }
        lock (harness.WriteSequences)
        {
            Assert.Equal(new uint[] { 0, 1, 2, 0 }, harness.WriteSequences.ToArray());
        }
        Assert.True(harness.ClientInitialKexAdvertisedStrict);
        Assert.False(harness.ClientRekeyKexAdvertisedStrict);
    }

    [Fact]
    public async Task MockServer_NonStrictRekey_IgnoresStrictMarkerAndKeepsSequenceCounters()
    {
        await using var harness = new MockKexHarness(
            advertiseStrict: false,
            rekey: new MockRekeyOptions(true, MessageType.SSH_MSG_IGNORE, MessageType.SSH_MSG_DEBUG)
        );
        await using var client = new SshClient("127.0.0.1", (ushort)harness.Port)
        {
            HostKeyCallback = TestHostKeys.AcceptAny,
            Algorithms = harness.ClientAlgorithms,
        };

        await client.ConnectAsync(Timeout());
        Assert.False(client.ConnectionInfo.StrictKeyExchange);
        await client.WriteMessageAsync(new DummyClientMessage(), Timeout());
        await harness.ReadyForRekey.Task.WaitAsync(Timeout());
        harness.TriggerRekey.TrySetResult();
        await harness.WaitForReadCountAsync(6).WaitAsync(Timeout());

        Assert.False(client.ConnectionInfo.StrictKeyExchange);
        await client.WriteMessageAsync(new DummyClientMessage(), Timeout());

        lock (harness.ReadSequences)
        {
            Assert.Equal(new uint[] { 2, 3, 4, 5, 6, 7 }, harness.ReadSequences.ToArray());
        }
        lock (harness.WriteSequences)
        {
            Assert.Equal(new uint[] { 2, 3, 4, 5 }, harness.WriteSequences.ToArray());
        }
        Assert.True(harness.ClientInitialKexAdvertisedStrict);
        Assert.False(harness.ClientRekeyKexAdvertisedStrict);
    }

    private sealed class DummyClientMessage : IClientMessage
    {
        public MessageType Type => (MessageType)200;

        public int GetPayloadSize() => 4;

        public void WritePayload(ref SpanWriter writer) => writer.WriteUInt32(42);
    }

    private sealed class StubKeyExchange : KeyExchangeAlgorithm
    {
        public override Task<KeyExchangeResult> ExchangeAsync(CancellationToken cancellationToken) =>
            Task.FromResult(new KeyExchangeResult(new byte[32], new BigInt(new BigInteger(12345))));

        protected override HashAlgorithm CreateHashAlgorithm() => SHA256.Create();
    }

    private sealed class RecordingCrypto : NoCrypto
    {
        private readonly List<uint> _sequences;
        private readonly TaskCompletionSource _readSignal;

        public RecordingCrypto(List<uint> sequences, TaskCompletionSource readSignal)
        {
            _sequences = sequences;
            _readSignal = readSignal;
        }

        internal override async Task<SshPacket> ReadPacketAsync(
            Stream stream,
            uint packetSequenceNumber,
            int hmacSize,
            bool isEtm,
            CancellationToken cancellationToken
        )
        {
            var packet = await base.ReadPacketAsync(stream, packetSequenceNumber, hmacSize, isEtm, cancellationToken);
            lock (_sequences)
            {
                _sequences.Add(packetSequenceNumber);
            }
            _readSignal.TrySetResult();
            return packet;
        }
    }

    private sealed class RecordingMac : MacAlgorithm
    {
        private readonly List<uint> _writeSequences;

        public RecordingMac(List<uint> writeSequences) => _writeSequences = writeSequences;

        public override int KeySize => 0;

        public override int OutputSize => 0;

        public override void Initialize(byte[] key) { }

        public override byte[] ComputeHash(uint sequenceNumber, SshPacket sshPacket)
        {
            lock (_writeSequences)
            {
                _writeSequences.Add(sequenceNumber);
            }
            return Array.Empty<byte>();
        }

        public override void ComputeHash(uint sequenceNumber, SshPacket sshPacket, Span<byte> destination) =>
            ComputeHash(sequenceNumber, sshPacket);

        public override bool VerifyMac(uint sequenceNumber, SshPacket sshPacket) => true;
    }

    private sealed record MockRekeyOptions(bool AdvertiseStrict, params MessageType[] InjectDuringRekey);

    private sealed class MockKexHarness : IAsyncDisposable
    {
        private readonly TcpListener _listener;
        private TcpClient? _serverClient;

        public int Port { get; }

        public List<uint> ReadSequences { get; } = [];

        public List<uint> WriteSequences { get; } = [];

        public TaskCompletionSource PostNewKeysRead { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public TaskCompletionSource ReadyForRekey { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public TaskCompletionSource TriggerRekey { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public bool? ClientInitialKexAdvertisedStrict { get; private set; }

        public bool? ClientRekeyKexAdvertisedStrict { get; private set; }

        public SshAlgorithms ClientAlgorithms { get; }

        public MockKexHarness(
            bool advertiseStrict,
            MessageType? injectDuringKex = null,
            MessageType? injectBeforeKexInit = null,
            MockRekeyOptions? rekey = null
        )
        {
            _listener = new TcpListener(IPAddress.Loopback, 0);
            _listener.Start();
            Port = ((IPEndPoint)_listener.LocalEndpoint).Port;

            ClientAlgorithms = new SshAlgorithms
            {
                KeyExchange = [new KeyExchangeDescriptor("test-kex", (_, _) => new StubKeyExchange())],
                Encryption =
                [
                    new AlgorithmDescriptor<CryptoAlgorithm>("test-crypto", () => new RecordingCrypto(ReadSequences, PostNewKeysRead)),
                ],
                Mac = [new AlgorithmDescriptor<MacAlgorithm>("test-mac", () => new RecordingMac(WriteSequences))],
            };

            _ = Task.Run(() => RunServerAsync(advertiseStrict, injectDuringKex, injectBeforeKexInit, rekey));
        }

        public async Task WaitForReadCountAsync(int count)
        {
            while (true)
            {
                lock (ReadSequences)
                {
                    if (ReadSequences.Count >= count)
                    {
                        return;
                    }
                }
                await Task.Delay(10);
            }
        }

        private async Task RunServerAsync(
            bool advertiseStrict,
            MessageType? injectDuringKex,
            MessageType? injectBeforeKexInit,
            MockRekeyOptions? rekey
        )
        {
            try
            {
                using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
                using var server = await _listener.AcceptTcpClientAsync(cts.Token);
                _serverClient = server;
                var stream = server.GetStream();

                await stream.WriteAsync("SSH-2.0-MockStrictServer\r\n"u8.ToArray(), cts.Token);
                await ReadClientVersionLineAsync(stream, cts.Token);

                if (injectBeforeKexInit.HasValue)
                {
                    await WritePlainPacketAsync(stream, (byte)injectBeforeKexInit.Value, [0x41], cts.Token);
                }

                await WritePlainPacketAsync(
                    stream,
                    (byte)MessageType.SSH_MSG_KEXINIT,
                    BuildServerKexInitPayload(advertiseStrict),
                    cts.Token
                );
                if (injectDuringKex.HasValue)
                {
                    await WritePlainPacketAsync(stream, (byte)injectDuringKex.Value, [0x42], cts.Token);
                }

                await WritePlainPacketAsync(stream, (byte)MessageType.SSH_MSG_NEWKEYS, [], cts.Token);
                // Post-NEWKEYS packet forces the client read loop to use the post-NEWKEYS sequence number.
                await WritePlainPacketAsync(stream, (byte)MessageType.SSH_MSG_IGNORE, [0x43], cts.Token);

                if (rekey != null)
                {
                    var (initialType, initialPayload) = await ReadPlainPacketAsync(stream, cts.Token);
                    if (initialType != (byte)MessageType.SSH_MSG_KEXINIT)
                    {
                        throw new InvalidOperationException($"Expected client KEXINIT but received {initialType}.");
                    }
                    ClientInitialKexAdvertisedStrict = HasStrictClientMarker(initialPayload);

                    await ExpectClientPacketAsync(stream, MessageType.SSH_MSG_NEWKEYS, cts.Token);
                    // Application packet written before rekey exercises the post-initial outbound sequence.
                    await ExpectClientPacketAsync(stream, (MessageType)200, cts.Token);
                    ReadyForRekey.TrySetResult();

                    await TriggerRekey.Task.WaitAsync(cts.Token);
                    await WritePlainPacketAsync(
                        stream,
                        (byte)MessageType.SSH_MSG_KEXINIT,
                        BuildServerKexInitPayload(rekey.AdvertiseStrict),
                        cts.Token
                    );

                    var (rekeyType, rekeyPayload) = await ReadPlainPacketAsync(stream, cts.Token);
                    if (rekeyType != (byte)MessageType.SSH_MSG_KEXINIT)
                    {
                        throw new InvalidOperationException($"Expected client rekey KEXINIT but received {rekeyType}.");
                    }
                    ClientRekeyKexAdvertisedStrict = HasStrictClientMarker(rekeyPayload);

                    foreach (var injected in rekey.InjectDuringRekey)
                    {
                        await WritePlainPacketAsync(stream, (byte)injected, [0x44], cts.Token);
                    }

                    await WritePlainPacketAsync(stream, (byte)MessageType.SSH_MSG_NEWKEYS, [], cts.Token);
                    // Post-rekey packet exercises the sequence reset (or continuation) after NEWKEYS.
                    await WritePlainPacketAsync(stream, (byte)MessageType.SSH_MSG_IGNORE, [0x45], cts.Token);
                }

                var buffer = new byte[4096];
                while (await stream.ReadAsync(buffer, cts.Token) > 0) { }
            }
            catch
            {
                // Server socket teardown on test disposal is expected.
            }
        }

        private static bool HasStrictClientMarker(byte[] payload)
        {
            var view = new Surfus.Shell.MessageViews.KeyExchange.KexInitView(payload);
            return view.KexAlgorithms.Contains("kex-strict-c-v00@openssh.com"u8);
        }

        private static async Task ExpectClientPacketAsync(Stream stream, MessageType expected, CancellationToken ct)
        {
            var (type, _) = await ReadPlainPacketAsync(stream, ct);
            if (type != (byte)expected)
            {
                throw new InvalidOperationException($"Expected client packet {expected} but received {type}.");
            }
        }

        private static async Task<(byte Type, byte[] Payload)> ReadPlainPacketAsync(Stream stream, CancellationToken ct)
        {
            var header = new byte[5];
            await ReadExactAsync(stream, header, ct);
            var packetLength = checked((int)BinaryPrimitives.ReadUInt32BigEndian(header));
            var body = new byte[packetLength - 1];
            await ReadExactAsync(stream, body, ct);
            var paddingLength = header[4];
            var payloadLength = body.Length - paddingLength;
            if (payloadLength < 1)
            {
                throw new InvalidOperationException("Client packet has no message type.");
            }
            return (body[0], body.AsSpan(1, payloadLength - 1).ToArray());
        }

        private static async Task ReadExactAsync(Stream stream, byte[] buffer, CancellationToken ct)
        {
            var pos = 0;
            while (pos < buffer.Length)
            {
                var n = await stream.ReadAsync(buffer.AsMemory(pos, buffer.Length - pos), ct);
                if (n == 0)
                {
                    throw new EndOfStreamException();
                }
                pos += n;
            }
        }

        private static byte[] BuildServerKexInitPayload(bool advertiseStrict)
        {
            using var ms = new MemoryStream();
            ms.Write(new byte[16]);
            void NameList(string names)
            {
                var bytes = Encoding.ASCII.GetBytes(names);
                Span<byte> len = stackalloc byte[4];
                BinaryPrimitives.WriteUInt32BigEndian(len, (uint)bytes.Length);
                ms.Write(len);
                ms.Write(bytes);
            }

            NameList(advertiseStrict ? "kex-strict-s-v00@openssh.com,test-kex" : "test-kex");
            NameList("rsa-sha2-256");
            NameList("test-crypto");
            NameList("test-crypto");
            NameList("test-mac");
            NameList("test-mac");
            NameList("none");
            NameList("none");
            NameList("");
            NameList("");
            ms.WriteByte(0);
            ms.Write(stackalloc byte[4]);
            return ms.ToArray();
        }

        private static async Task ReadClientVersionLineAsync(Stream stream, CancellationToken ct)
        {
            var one = new byte[1];
            while (true)
            {
                var n = await stream.ReadAsync(one, ct);
                if (n == 0 || one[0] == (byte)'\n')
                {
                    return;
                }
            }
        }

        private static async Task WritePlainPacketAsync(Stream stream, byte type, byte[] payload, CancellationToken ct)
        {
            var packetLength = 2 + payload.Length;
            var padding = (8 - ((packetLength + 4) % 8)) % 8;
            if (padding < 4)
            {
                padding += 8;
            }
            packetLength += padding;

            var frame = new byte[4 + packetLength];
            BinaryPrimitives.WriteUInt32BigEndian(frame.AsSpan(0, 4), (uint)packetLength);
            frame[4] = (byte)padding;
            frame[5] = type;
            payload.CopyTo(frame.AsSpan(6));
            await stream.WriteAsync(frame, ct);
            await stream.FlushAsync(ct);
        }

        public ValueTask DisposeAsync()
        {
            try
            {
                _serverClient?.Close();
            }
            catch { }

            try
            {
                _listener.Stop();
            }
            catch { }
            return ValueTask.CompletedTask;
        }
    }
}

[Collection("OpenSSH")]
public sealed class StrictKexOpenSshTests
{
    private static CancellationToken Timeout(int seconds = 30) => new CancellationTokenSource(TimeSpan.FromSeconds(seconds)).Token;

    [Fact]
    public async Task OpenSsh_StrictKex_NonEtmCipherAndMac_HandlesSequenceResetAndRekeys()
    {
        await using var server = await OpenSshTestServer.StartAsync(ciphers: "aes128-ctr", macs: "hmac-sha2-256", rekeyLimit: "64K");

        await using var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
        await client.ConnectAsync(Timeout());
        Assert.True(client.ConnectionInfo.StrictKeyExchange);

        var key = new PrivateKeyAuth(File.ReadAllText(server.PrivateKeyPath));
        await client.AuthenticateAsync(Environment.UserName, key, Timeout());

        // Move 256 KiB through a channel with a 64 KiB RekeyLimit to force multiple strict rekeys.
        var command = await client.CreateCommandAsync(Timeout());
        await command.StartAsync("head -c 262144 /dev/zero", Timeout());
        long total = 0;
        var buffer = new byte[16 * 1024];
        while (true)
        {
            var n = await command.StandardOutput.ReadAsync(buffer, Timeout());
            if (n == 0)
            {
                break;
            }
            total += n;
        }
        Assert.Equal(262144, total);

        var followUp = await client.CreateCommandAsync(Timeout());
        await followUp.StartAsync("echo after_strict_rekey", Timeout());
        var output = new MemoryStream();
        await followUp.StandardOutput.CopyToAsync(output, Timeout());
        Assert.Contains("after_strict_rekey", Encoding.UTF8.GetString(output.ToArray()));
    }

    [Fact]
    public async Task OpenSsh_DefaultAlgorithms_NegotiatesStrictKexAndConnects()
    {
        await using var server = await OpenSshTestServer.StartAsync();
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
        await client.ConnectAsync(Timeout());
        Assert.True(client.ConnectionInfo.StrictKeyExchange);
        Assert.True(client.IsConnected);
    }
}
