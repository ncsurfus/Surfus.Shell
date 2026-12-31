using System;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Surfus.Shell.Tests
{
    [TestClass]
    public class ChannelCloseTests
    {
        [TestMethod]
        public async Task CloseAsyncCompletesWithoutRemoteTraffic()
        {
            await using var client = new SshClient("example.test");
            var channel = new SshChannel(client, 0);
            await channel.CloseAsync(CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(2));
        }
    }
}
