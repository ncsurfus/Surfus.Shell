using System.Buffers.Binary;
using System.Text;
using Surfus.Shell.Exceptions;
using Surfus.Shell.Messages;
using Surfus.Shell.Messages.Channel;
using Surfus.Shell.Messages.Channel.Requests;

namespace Surfus.Shell.Tests;

public class SftpChannelTests
{
    private static CancellationToken Timeout(int seconds = 5) => new CancellationTokenSource(TimeSpan.FromSeconds(seconds)).Token;

    [Fact]
    public async Task ConnectAsync_RequestsSubsystemAndUsesChannelStreams()
    {
        await using var server = new FakeSftpServer();
        var channel = await TestChannelFactory.OpenChannelAsync();
        await using var bridge = new ChannelSftpBridge(channel, server);
        await using var client = new SftpClient(channel);

        await client.ConnectAsync(Timeout());

        Assert.True(client.IsConnected);
        Assert.True(bridge.SubsystemRequested);
        Assert.Equal("sftp", bridge.RequestedSubsystem);
        Assert.Equal("/canonical", await client.GetRealPathAsync("/a/../canonical", Timeout()));

        using var destination = new MemoryStream();
        await client.DownloadAsync("/welcome.txt", destination, Timeout());
        Assert.Equal("hello sftp", Encoding.UTF8.GetString(destination.ToArray()));

        await client.DisposeAsync();
        Assert.False(channel.IsOpen);
        Assert.Contains(bridge.Sent, message => message is ChannelClose);
    }

    [Fact]
    public async Task ConnectAsync_DiscardsBufferedStderrDiagnosticsAndCreditsWindow()
    {
        await using var server = new FakeSftpServer();
        var channel = await TestChannelFactory.OpenChannelAsync();
        await using var bridge = new ChannelSftpBridge(channel, server);
        await using var client = new SftpClient(channel);

        using var diagnostics = TestMessageFactory.CreateChannelExtendedData(new byte[80 * 1024], channel.ClientId);
        await ((IMessageHandler)channel).ProcessMessageAsync(diagnostics);

        await client.ConnectAsync(Timeout());
        using var destination = new MemoryStream();
        await client.DownloadAsync("/welcome.txt", destination, Timeout());
        Assert.Equal("hello sftp", Encoding.UTF8.GetString(destination.ToArray()));
        Assert.True(client.IsConnected);

        var deadline = DateTime.UtcNow.AddSeconds(2);
        while (!bridge.Sent.Any(message => message is ChannelWindowAdjust) && DateTime.UtcNow < deadline)
        {
            await Task.Delay(10);
        }
        Assert.Contains(bridge.Sent, message => message is ChannelWindowAdjust);
    }

    [Fact]
    public async Task ConnectAsync_RejectsSubsystemFailureAndClosesChannel()
    {
        await using var server = new FakeSftpServer();
        var channel = await TestChannelFactory.OpenChannelAsync();
        await using var bridge = new ChannelSftpBridge(channel, server, acceptSubsystem: false);
        await using var client = new SftpClient(channel);

        var ex = await Assert.ThrowsAsync<SshException>(() => client.ConnectAsync(Timeout()));

        Assert.Contains("request failure", ex.Message, StringComparison.OrdinalIgnoreCase);
        Assert.False(client.IsConnected);
        Assert.False(channel.IsOpen);
        Assert.Contains(bridge.Sent, message => message is ChannelClose);
    }

    private sealed class ChannelSftpBridge : IAsyncDisposable
    {
        private readonly SshChannel _channel;
        private readonly FakeSftpServer _server;
        private readonly bool _acceptSubsystem;
        private readonly CancellationTokenSource _cts = new();
        private readonly object _sentLock = new();
        private readonly List<IClientMessage> _sent = new();
        private readonly Task _pump;

        public ChannelSftpBridge(SshChannel channel, FakeSftpServer server, bool acceptSubsystem = true)
        {
            _channel = channel;
            _server = server;
            _acceptSubsystem = acceptSubsystem;
            channel.Inbox.OnSend = async (message, _) =>
            {
                lock (_sentLock)
                {
                    _sent.Add(message);
                }
                switch (message)
                {
                    case ChannelRequestSubsystem request:
                        SubsystemRequested = true;
                        RequestedSubsystem = request.Subsystem;
                        await DeliverChannelReplyAsync(
                                _acceptSubsystem ? MessageType.SSH_MSG_CHANNEL_SUCCESS : MessageType.SSH_MSG_CHANNEL_FAILURE
                            )
                            .ConfigureAwait(false);
                        break;
                    case ChannelData data:
                        await server.ClientStream.WriteAsync(data.Data, CancellationToken.None).ConfigureAwait(false);
                        break;
                }
            };
            _pump = PumpAsync();
        }

        public bool SubsystemRequested { get; private set; }
        public string? RequestedSubsystem { get; private set; }
        public IClientMessage[] Sent
        {
            get
            {
                lock (_sentLock)
                {
                    return _sent.ToArray();
                }
            }
        }

        private async Task PumpAsync()
        {
            var buffer = new byte[4096];
            try
            {
                while (!_cts.IsCancellationRequested)
                {
                    var read = await _server.ClientStream.ReadAsync(buffer.AsMemory(), _cts.Token).ConfigureAwait(false);
                    if (read == 0)
                    {
                        break;
                    }
                    var message = TestMessageFactory.CreateChannelData(buffer.AsSpan(0, read), _channel.ClientId);
                    await ((IMessageHandler)_channel).ProcessMessageAsync(message).ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException) { }
            catch (ObjectDisposedException) { }
            catch (SshException) { }
        }

        private async Task DeliverChannelReplyAsync(MessageType type)
        {
            var payload = new byte[4];
            BinaryPrimitives.WriteUInt32BigEndian(payload.AsSpan(0), _channel.ClientId);
            using var message = TestChannelFactory.CreateMessage(type, payload);
            await ((IMessageHandler)_channel).ProcessMessageAsync(message).ConfigureAwait(false);
        }

        public async ValueTask DisposeAsync()
        {
            _cts.Cancel();
            try
            {
                await _pump.WaitAsync(Timeout()).ConfigureAwait(false);
            }
            catch { }
            _cts.Dispose();
        }
    }
}
