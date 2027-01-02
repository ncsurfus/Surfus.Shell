using Surfus.Shell.Exceptions;

namespace Surfus.Shell.Tests;

public class NetconfClientOptionsTests
{
    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(NetconfClientOptions.MaxAllowedMessageSize + 1)]
    public async Task CreateNetconfClientAsync_InvalidMaxMessageSize_Throws(int maxMessageSize)
    {
        await using var client = new SshClient("127.0.0.1");
        var options = new NetconfClientOptions { MaxMessageSize = maxMessageSize };

        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => client.CreateNetconfClientAsync(options: options));
    }

    [Fact]
    public async Task CreateNetconfClientAsync_InvalidXmlAndPendingOptions_Throw()
    {
        await using var client = new SshClient("127.0.0.1");

        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() =>
            client.CreateNetconfClientAsync(options: new NetconfClientOptions { MaxXmlDepth = 0 })
        );
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() =>
            client.CreateNetconfClientAsync(options: new NetconfClientOptions { MaxXmlElements = 0 })
        );
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() =>
            client.CreateNetconfClientAsync(options: new NetconfClientOptions { MaxPendingRequests = 0 })
        );
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() =>
            client.CreateNetconfClientAsync(
                options: new NetconfClientOptions { MaxPendingRequests = NetconfClientOptions.MaxAllowedPendingRequests + 1 }
            )
        );
    }

    [Fact]
    public async Task CreateNetconfClientAsync_NullClient_Throws()
    {
        await Assert.ThrowsAsync<ArgumentNullException>(() => NetconfClientExtensions.CreateNetconfClientAsync(null!));
    }

    [Fact]
    public async Task CreateNetconfClientAsync_PreCancelledToken_ThrowsBeforeConnecting()
    {
        await using var client = new SshClient("127.0.0.1");
        using var cts = new CancellationTokenSource();
        cts.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => client.CreateNetconfClientAsync(cts.Token));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public async Task CreateSubsystemChannelAsync_InvalidName_Throws(string? subsystem)
    {
        await using var client = new SshClient("127.0.0.1");

        await Assert.ThrowsAnyAsync<ArgumentException>(() => client.CreateSubsystemChannelAsync(subsystem!));
    }

    [Fact]
    public async Task CreateSubsystemChannelAsync_NullClient_Throws()
    {
        await Assert.ThrowsAsync<ArgumentNullException>(() => SshClientExtensions.CreateSubsystemChannelAsync(null!, "netconf"));
    }
}
