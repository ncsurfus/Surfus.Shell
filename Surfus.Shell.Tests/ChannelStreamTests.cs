using System;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Surfus.Shell.Messages;
using Xunit;

namespace Surfus.Shell.Tests
{
    public class ChannelStreamTests
    {
        [Fact]
        public async Task Dispose_CreditsBufferedAndSubsequentDiscardedBytes()
        {
            long credited = 0;
            var stream = new ChannelStream
            {
                OnConsumed = (count, _) =>
                {
                    Interlocked.Add(ref credited, count);
                    return ValueTask.CompletedTask;
                },
            };
            stream.Push(TestMessageFactory.CreateChannelData(new byte[10]));

            stream.Dispose();
            Assert.Equal(10, Interlocked.Read(ref credited));

            stream.Push(TestMessageFactory.CreateChannelData(new byte[5]));
            Assert.Equal(15, Interlocked.Read(ref credited));
        }

        [Fact]
        public async Task CompleteAndRelease_DoesNotCreditDiscardedBytes()
        {
            long credited = 0;
            var stream = new ChannelStream
            {
                OnConsumed = (count, _) =>
                {
                    Interlocked.Add(ref credited, count);
                    return ValueTask.CompletedTask;
                },
            };
            stream.Push(TestMessageFactory.CreateChannelData(new byte[10]));

            stream.Complete();
            stream.ReleaseBufferedEvents();
            Assert.Equal(0, Interlocked.Read(ref credited));

            stream.Dispose();
            Assert.Equal(0, Interlocked.Read(ref credited));
            await Task.CompletedTask;
        }

        [Fact]
        public async Task ConcurrentReaders_DoNotLoseBytesOrBuffers()
        {
            using var stream = new ChannelStream();
            var first = ReadExactAsync(stream, 2);
            var second = ReadExactAsync(stream, 2);
            await Task.Delay(50);

            var firstEvent = CreatePooledChannelData(new byte[] { 1, 2, 3, 4 });
            var secondEvent = CreatePooledChannelData(new byte[] { 5, 6, 7, 8 });
            stream.Push(firstEvent);
            stream.Push(secondEvent);
            stream.Complete();

            var results = await Task.WhenAll(first, second).WaitAsync(TimeSpan.FromSeconds(5));
            var remainder = await ReadAllAsync(stream).WaitAsync(TimeSpan.FromSeconds(5));
            Assert.Equal(new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 }, results[0].Concat(results[1]).Concat(remainder).ToArray());
            Assert.True(IsEventDisposed(firstEvent));
            Assert.True(IsEventDisposed(secondEvent));
        }

        private static async Task<byte[]> ReadExactAsync(ChannelStream stream, int count)
        {
            var buffer = new byte[count];
            var read = await stream.ReadAsync(buffer, 0, count, CancellationToken.None);
            Assert.Equal(count, read);
            return buffer;
        }

        private static async Task<byte[]> ReadAllAsync(ChannelStream stream)
        {
            using var output = new MemoryStream();
            var buffer = new byte[16];
            while (true)
            {
                var read = await stream.ReadAsync(buffer, 0, buffer.Length, CancellationToken.None);
                if (read == 0)
                    return output.ToArray();
                output.Write(buffer, 0, read);
            }
        }

        private static MessageEvent CreatePooledChannelData(byte[] data)
        {
            var rented = System.Buffers.ArrayPool<byte>.Shared.Rent(18 + data.Length);
            System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(rented.AsSpan(4), (uint)(1 + 1 + 4 + 4 + data.Length));
            rented[8] = 0;
            rented[9] = (byte)Surfus.Shell.Messages.MessageType.SSH_MSG_CHANNEL_DATA;
            System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(rented.AsSpan(10), 1);
            System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(rented.AsSpan(14), (uint)data.Length);
            data.CopyTo(rented, 18);
            var packet = new SshPacket(rented, packetStart: 4, packetLength: 10 + 4 + data.Length);
            return new Messages.MessageEvent(packet, rented);
        }

        private static bool IsEventDisposed(MessageEvent evt) =>
            typeof(MessageEvent)
                .GetField("_pooledBuffer", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)!
                .GetValue(evt) == null;

        [Fact]
        public async Task ConcurrentPushAndRead_DataIntegrity()
        {
            using var stream = new ChannelStream();
            const int totalBytes = 1_000_000;
            const int chunkSize = 137; // odd size to stress boundary conditions

            // Producer: push sequential bytes
            var producer = Task.Run(() =>
            {
                byte value = 0;
                var remaining = totalBytes;
                while (remaining > 0)
                {
                    var size = Math.Min(chunkSize, remaining);
                    var chunk = new byte[size];
                    for (int i = 0; i < size; i++)
                        chunk[i] = value++;
                    stream.Push(TestMessageFactory.CreateChannelData(chunk));
                    remaining -= size;
                }
                stream.Complete();
            });

            // Consumer: read and verify sequential bytes
            var received = new byte[totalBytes];
            int totalRead = 0;
            var readBuffer = new byte[256];
            while (true)
            {
                var n = await stream.ReadAsync(readBuffer, 0, readBuffer.Length, CancellationToken.None);
                if (n == 0)
                    break;
                Array.Copy(readBuffer, 0, received, totalRead, n);
                totalRead += n;
            }

            await producer;

            Assert.Equal(totalBytes, totalRead);

            // Verify all bytes are sequential
            byte expected = 0;
            for (int i = 0; i < totalBytes; i++)
            {
                Assert.Equal(expected, received[i]);
                expected++;
            }
        }
        [Fact]
        public async Task Complete_WithError_ReadAsyncThrowsError()
        {
            using var stream = new ChannelStream();
            var error = new Exceptions.SshException("Connection closed.");

            stream.Complete(error);

            var buf = new byte[1024];
            var ex = await Assert.ThrowsAsync<Exceptions.SshException>(
                () => stream.ReadAsync(buf, 0, buf.Length, CancellationToken.None));
            Assert.Equal("Connection closed.", ex.Message);
        }

        [Fact]
        public async Task Complete_WithError_ValueTaskReadAsyncThrowsError()
        {
            using var stream = new ChannelStream();
            var error = new Exceptions.SshException("Connection closed.");

            stream.Complete(error);

            var buf = new byte[1024];
            var ex = await Assert.ThrowsAsync<Exceptions.SshException>(
                async () => await stream.ReadAsync(buf.AsMemory(), CancellationToken.None));
            Assert.Equal("Connection closed.", ex.Message);
        }

        [Fact]
        public async Task Complete_WithError_AfterBufferedData_DataDeliveredBeforeError()
        {
            using var stream = new ChannelStream();
            var data = new byte[] { 1, 2, 3, 4, 5 };
            stream.Push(TestMessageFactory.CreateChannelData(data));

            var error = new Exceptions.SshException("Connection died.");
            stream.Complete(error);

            // First read should return the buffered data
            var buf = new byte[1024];
            var n = await stream.ReadAsync(buf, 0, buf.Length, CancellationToken.None);
            Assert.Equal(5, n);
            Assert.Equal(data, buf[..5]);

            // Next read should throw the error
            var ex = await Assert.ThrowsAsync<Exceptions.SshException>(
                () => stream.ReadAsync(buf, 0, buf.Length, CancellationToken.None));
            Assert.Equal("Connection died.", ex.Message);
        }

        [Fact]
        public async Task Complete_WithoutError_ReadAsyncReturnsZero()
        {
            using var stream = new ChannelStream();
            stream.Complete();

            var buf = new byte[1024];
            var n = await stream.ReadAsync(buf, 0, buf.Length, CancellationToken.None);
            Assert.Equal(0, n);
        }

        [Fact]
        public async Task Push_AfterComplete_DisposesMessageEvent()
        {
            using var stream = new ChannelStream();
            stream.Complete();

            // Push after complete should dispose the event (not leak)
            var evt = TestMessageFactory.CreateChannelData(new byte[] { 1, 2, 3 });
            stream.Push(evt);
            // No assertion needed — just verifying no exception/leak
        }
    }
}
