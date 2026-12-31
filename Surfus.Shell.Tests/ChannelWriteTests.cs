using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Surfus.Shell.Messages;

namespace Surfus.Shell.Tests
{
    [TestClass]
    public class ChannelWriteTests
    {
        private const BindingFlags PrivateInstance = BindingFlags.Instance | BindingFlags.NonPublic;

        [TestMethod]
        public async Task WriteDataAsyncSendsCorrectBytesAcrossWindowAdjust()
        {
            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            try
            {
                using var tcpClient = new TcpClient();
                var port = ((IPEndPoint)listener.LocalEndpoint).Port;
                var connectTask = tcpClient.ConnectAsync(IPAddress.Loopback, port);
                using var serverClient = await listener.AcceptTcpClientAsync().WaitAsync(TimeSpan.FromSeconds(2));
                await connectTask.WaitAsync(TimeSpan.FromSeconds(2));
                var serverStream = serverClient.GetStream();

                await using var client = new SshClient("example.test");
                typeof(SshClient).GetField("_tcpStream", PrivateInstance)!.SetValue(client, tcpClient.GetStream());
                var channel = new SshChannel(client, 0);
                var windowField = typeof(SshChannel).GetField("_sendWindow", PrivateInstance)!;
                windowField.SetValue(channel, Convert.ChangeType(10, windowField.FieldType));

                var payload = Encoding.ASCII.GetBytes("0123456789abcdefghijklmno");
                var writeTask = channel.WriteDataAsync(payload, CancellationToken.None);

                var first = await ReadChannelDataAsync(serverStream).WaitAsync(TimeSpan.FromSeconds(2));
                Assert.AreEqual("0123456789", Encoding.ASCII.GetString(first));

                SendWindowAdjust(channel, 20);

                var second = await ReadChannelDataAsync(serverStream).WaitAsync(TimeSpan.FromSeconds(2));
                await writeTask.WaitAsync(TimeSpan.FromSeconds(2));
                Assert.AreEqual("abcdefghijklmno", Encoding.ASCII.GetString(second));
            }
            finally
            {
                listener.Stop();
            }
        }

        private static void SendWindowAdjust(SshChannel channel, uint amount)
        {
            var field = typeof(SshChannel).GetField("WindowAdjust", PrivateInstance)!;
            var channelObject = field.GetValue(channel)!;
            var writer = channelObject.GetType().GetProperty("Writer")!.GetValue(channelObject)!;
            var value = Convert.ChangeType(amount, writer.GetType().GetGenericArguments()[0]);
            writer.GetType().GetMethod("TryWrite")!.Invoke(writer, new[] { value });
        }

        private static async Task<byte[]> ReadChannelDataAsync(NetworkStream stream)
        {
            var lengthBytes = await ReadExactAsync(stream, 4);
            var packetLength = (uint)(lengthBytes[0] << 24 | lengthBytes[1] << 16 | lengthBytes[2] << 8 | lengthBytes[3]);
            var body = await ReadExactAsync(stream, (int)packetLength);
            var paddingLength = body[0];
            var payloadLength = (int)packetLength - 1 - paddingLength;
            var payload = body.AsSpan(1, payloadLength).ToArray();
            Assert.AreEqual((byte)MessageType.SSH_MSG_CHANNEL_DATA, payload[0]);
            var dataLength = (int)(payload[5] << 24 | payload[6] << 16 | payload[7] << 8 | payload[8]);
            return payload.AsSpan(9, dataLength).ToArray();
        }

        private static async Task<byte[]> ReadExactAsync(NetworkStream stream, int count)
        {
            var buffer = new byte[count];
            var offset = 0;
            while (offset < count)
            {
                var read = await stream.ReadAsync(buffer.AsMemory(offset, count - offset));
                if (read == 0)
                {
                    throw new EndOfStreamException();
                }
                offset += read;
            }
            return buffer;
        }
    }
}
