using System;
using System.Reflection;
using System.Text;
using System.Threading;
using System.Threading.Channels;
using System.Threading.Tasks;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Surfus.Shell.Tests
{
    [TestClass]
    public class TerminalExpectTests
    {
        [TestMethod]
        public async Task ExpectAsyncReadsUntilMatchAndReturnsPrefix()
        {
            var client = new SshClient("example.test");
            var channel = new SshChannel(client, 0);
            var terminal = new SshTerminal(client, channel);
            var flags = BindingFlags.Instance | BindingFlags.NonPublic;
            var stateField = typeof(SshTerminal).GetField("_terminalState", flags)!;
            stateField.SetValue(terminal, Enum.Parse(stateField.FieldType, "Opened"));
            var dataField = typeof(SshChannel).GetField("DataReceived", flags)!;
            var dataChannel = (Channel<Memory<byte>>)dataField.GetValue(channel)!;
            Assert.IsTrue(dataChannel.Writer.TryWrite(Encoding.UTF8.GetBytes("abcXYZtail").AsMemory()));

            var matched = await terminal.ExpectAsync("XYZ", CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(2));
            Assert.AreEqual("abcXYZ", matched);
            var rest = await terminal.ReadAsync(CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(2));
            Assert.AreEqual("tail", rest);
        }
    }
}
