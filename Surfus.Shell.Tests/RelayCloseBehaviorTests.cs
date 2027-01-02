using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text;
using Surfus.Shell.Messages;
using Surfus.Shell.Messages.Channel;

namespace Surfus.Shell.Tests;

public class RelayCloseBehaviorTests
{
    private static CancellationToken Timeout(int seconds = 5) =>
        new CancellationTokenSource(TimeSpan.FromSeconds(seconds)).Token;

    [Fact]
    public async Task Relay_RemoteEofOnly_PreservesHalfCloseAndLocalWrites()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var sent = new List<(IClientMessage Message, byte[]? Data)>();
        channel.Inbox.OnSend = (message, _) =>
        {
            var copy = message is ChannelData data ? data.Data.ToArray() : null;
            lock (sent)
            {
                sent.Add((message, copy));
            }
            return Task.CompletedTask;
        };

        var (local, accepted) = await StartLocalPairAsync();
        using var localClient = local;
        var relayTask = SshClientExtensions.RelayConnectionAsync(accepted, channel, CancellationToken.None);
        var localStream = localClient.GetStream();

        await DeliverDataAsync(channel, "response before eof"u8.ToArray());
        await TestChannelFactory.DeliverChannelMessageAsync(channel, MessageType.SSH_MSG_CHANNEL_EOF);

        Assert.Equal(
            "response before eof",
            Encoding.UTF8.GetString(await Socks5TestSupport.ReadToEofAsync(localStream, Timeout()))
        );
        await Task.Delay(50);
        Assert.False(relayTask.IsCompleted);
        Assert.True(channel.IsOpen);

        var request = "request after remote eof"u8.ToArray();
        await localStream.WriteAsync(request, Timeout());
        await localStream.FlushAsync(Timeout());
        await WaitUntilAsync(
            () => SentData(sent) == "request after remote eof",
            TimeSpan.FromSeconds(2)
        );
        Assert.DoesNotContain(sent, item => item.Message is ChannelEof or ChannelClose);

        localClient.Client.Shutdown(SocketShutdown.Send);
        await relayTask.WaitAsync(Timeout());
        Assert.Contains(sent, item => item.Message is ChannelEof);
        await channel.DisposeAsync();
        accepted.Dispose();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Relay_RemoteFullClose_DrainsBufferedOutputAndTerminatesIdleLocalRelay(
        bool sendEofBeforeClose
    )
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var sent = new List<IClientMessage>();
        channel.Inbox.OnSend = (message, _) =>
        {
            lock (sent)
            {
                sent.Add(message);
            }
            return Task.CompletedTask;
        };

        var (local, accepted) = await StartLocalPairAsync();
        using var localClient = local;
        var relayTask = SshClientExtensions.RelayConnectionAsync(accepted, channel, CancellationToken.None);
        var localStream = localClient.GetStream();

        await DeliverDataAsync(channel, "buffered response"u8.ToArray());
        if (sendEofBeforeClose)
        {
            await TestChannelFactory.DeliverChannelMessageAsync(channel, MessageType.SSH_MSG_CHANNEL_EOF);
        }
        await TestChannelFactory.DeliverChannelMessageAsync(channel, MessageType.SSH_MSG_CHANNEL_CLOSE);

        // The local client never shuts down its write side; full remote close must still end the relay.
        Assert.Equal(
            "buffered response",
            Encoding.UTF8.GetString(await Socks5TestSupport.ReadToEofAsync(localStream, Timeout()))
        );
        await relayTask.WaitAsync(Timeout());
        await WaitUntilAsync(
            () =>
            {
                lock (sent)
                {
                    return sent.Any(message => message is ChannelClose);
                }
            },
            TimeSpan.FromSeconds(2)
        );
        Assert.False(channel.IsOpen);
        await channel.DisposeAsync();
        accepted.Dispose();
    }

    private static async Task<(TcpClient Local, TcpClient Accepted)> StartLocalPairAsync()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try
        {
            var local = new TcpClient();
            var connectTask = local.ConnectAsync(IPAddress.Loopback, ((IPEndPoint)listener.LocalEndpoint).Port, Timeout());
            var accepted = await listener.AcceptTcpClientAsync(Timeout());
            await connectTask;
            return (local, accepted);
        }
        finally
        {
            listener.Stop();
        }
    }

    private static async Task DeliverDataAsync(SshChannel channel, byte[] data)
    {
        var payload = new byte[8 + data.Length];
        BinaryPrimitives.WriteUInt32BigEndian(payload.AsSpan(0), channel.ClientId);
        BinaryPrimitives.WriteUInt32BigEndian(payload.AsSpan(4), (uint)data.Length);
        data.CopyTo(payload, 8);
        var message = TestChannelFactory.CreateMessage(MessageType.SSH_MSG_CHANNEL_DATA, payload);
        Assert.True(await ((IMessageHandler)channel).ProcessMessageAsync(message));
    }

    private static string SentData(List<(IClientMessage Message, byte[]? Data)> sent)
    {
        lock (sent)
        {
            return string.Concat(
                sent.Where(item => item.Data != null).Select(item => Encoding.UTF8.GetString(item.Data!))
            );
        }
    }

    private static async Task WaitUntilAsync(Func<bool> condition, TimeSpan timeout)
    {
        var deadline = DateTime.UtcNow + timeout;
        while (!condition())
        {
            if (DateTime.UtcNow >= deadline)
            {
                throw new TimeoutException("Condition was not met within the timeout.");
            }
            await Task.Delay(10);
        }
    }
}
