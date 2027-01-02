using System;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Surfus.Shell.Exceptions;

namespace Surfus.Shell
{
    internal enum NetconfFramingMode
    {
        EndOfMessage,
        Chunked,
    }

    internal sealed class NetconfFramingReader
    {
        private const int MinAverageChunkSize = 256;
        private const string ChunkedEndedMessage = "The NETCONF session ended inside a chunked message.";
        private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);
        internal static readonly byte[] EomDelimiter = Encoding.ASCII.GetBytes("]]>]]>");
        private static readonly int[] EomDelimiterPrefix = BuildPrefixTable(EomDelimiter);

        private readonly Stream _stream;
        private readonly int _maxMessageSize;
        private readonly byte[] _buffer = new byte[8192];
        private int _offset;
        private int _count;

        internal NetconfFramingReader(Stream stream, int maxMessageSize)
        {
            _stream = stream;
            _maxMessageSize = maxMessageSize;
        }

        internal Task<string?> ReadMessageAsync(NetconfFramingMode mode, CancellationToken cancellationToken) =>
            mode == NetconfFramingMode.EndOfMessage ? ReadEomMessageAsync(cancellationToken) : ReadChunkedMessageAsync(cancellationToken);

        private static int[] BuildPrefixTable(byte[] pattern)
        {
            var table = new int[pattern.Length];
            var j = 0;
            for (var i = 1; i < pattern.Length; i++)
            {
                while (j > 0 && pattern[i] != pattern[j])
                {
                    j = table[j - 1];
                }
                if (pattern[i] == pattern[j])
                {
                    j++;
                }
                table[i] = j;
            }
            return table;
        }

        private async ValueTask<int> ReadByteAsync(CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (_offset >= _count)
            {
                _count = await _stream.ReadAsync(_buffer.AsMemory(), cancellationToken).ConfigureAwait(false);
                _offset = 0;
                if (_count == 0)
                {
                    return -1;
                }
            }
            return _buffer[_offset++];
        }

        private async ValueTask<int> ReadRequiredByteAsync(CancellationToken cancellationToken, string endMessage)
        {
            var value = await ReadByteAsync(cancellationToken).ConfigureAwait(false);
            if (value < 0)
            {
                throw new NetconfProtocolException(endMessage);
            }
            return value;
        }

        private async Task<string?> ReadEomMessageAsync(CancellationToken cancellationToken)
        {
            using var message = new MemoryStream();
            var matched = 0;
            while (true)
            {
                var value = await ReadByteAsync(cancellationToken).ConfigureAwait(false);
                if (value < 0)
                {
                    if (message.Length == 0)
                    {
                        return null;
                    }
                    throw new NetconfProtocolException("The NETCONF session ended before the end-of-message delimiter was received.");
                }

                if (message.Length >= (long)_maxMessageSize + EomDelimiter.Length)
                {
                    throw new NetconfProtocolException($"The NETCONF message exceeds the maximum size of {_maxMessageSize} bytes.");
                }

                var current = (byte)value;
                message.WriteByte(current);
                while (matched > 0 && current != EomDelimiter[matched])
                {
                    matched = EomDelimiterPrefix[matched - 1];
                }
                if (current == EomDelimiter[matched])
                {
                    matched++;
                }
                if (matched == EomDelimiter.Length)
                {
                    return DecodeUtf8(message.GetBuffer(), 0, (int)message.Length - EomDelimiter.Length);
                }
            }
        }

        private async Task<string?> ReadChunkedMessageAsync(CancellationToken cancellationToken)
        {
            var value = await ReadByteAsync(cancellationToken).ConfigureAwait(false);
            if (value < 0)
            {
                return null;
            }
            if (value != '\n')
            {
                throw new NetconfProtocolException("Malformed chunked NETCONF message: expected a leading newline.");
            }

            using var message = new MemoryStream();
            var maxChunks = Math.Max(1, _maxMessageSize / MinAverageChunkSize);
            var chunkCount = 0;
            while (true)
            {
                value = await ReadRequiredByteAsync(cancellationToken, ChunkedEndedMessage).ConfigureAwait(false);
                if (value != '#')
                {
                    throw new NetconfProtocolException("Malformed chunked NETCONF message: expected '#'.");
                }

                value = await ReadRequiredByteAsync(cancellationToken, ChunkedEndedMessage).ConfigureAwait(false);
                if (value == '#')
                {
                    value = await ReadRequiredByteAsync(cancellationToken, ChunkedEndedMessage).ConfigureAwait(false);
                    if (value != '\n')
                    {
                        throw new NetconfProtocolException("Malformed chunked NETCONF message: expected a newline after the end marker.");
                    }
                    if (message.Length == 0)
                    {
                        throw new NetconfProtocolException("Malformed chunked NETCONF message: no chunks were sent.");
                    }
                    return DecodeUtf8(message.GetBuffer(), 0, (int)message.Length);
                }

                if (value < '1' || value > '9')
                {
                    throw new NetconfProtocolException("Malformed chunked NETCONF message: invalid chunk size.");
                }

                long chunkSize = value - '0';
                if (chunkSize > _maxMessageSize)
                {
                    throw new NetconfProtocolException($"The NETCONF message exceeds the maximum size of {_maxMessageSize} bytes.");
                }
                while (true)
                {
                    value = await ReadRequiredByteAsync(cancellationToken, ChunkedEndedMessage).ConfigureAwait(false);
                    if (value == '\n')
                    {
                        break;
                    }
                    if (value < '0' || value > '9')
                    {
                        throw new NetconfProtocolException("Malformed chunked NETCONF message: invalid chunk size.");
                    }
                    chunkSize = chunkSize * 10 + (value - '0');
                    if (chunkSize > _maxMessageSize)
                    {
                        throw new NetconfProtocolException($"The NETCONF message exceeds the maximum size of {_maxMessageSize} bytes.");
                    }
                }

                if (chunkCount >= maxChunks)
                {
                    throw new NetconfProtocolException($"The NETCONF message exceeds the maximum of {maxChunks} chunks.");
                }
                if (message.Length + chunkSize > _maxMessageSize)
                {
                    throw new NetconfProtocolException($"The NETCONF message exceeds the maximum size of {_maxMessageSize} bytes.");
                }

                await ReadExactToAsync(message, (int)chunkSize, cancellationToken).ConfigureAwait(false);
                chunkCount++;

                value = await ReadRequiredByteAsync(cancellationToken, ChunkedEndedMessage).ConfigureAwait(false);
                if (value != '\n')
                {
                    throw new NetconfProtocolException("Malformed chunked NETCONF message: expected a newline after chunk data.");
                }
            }
        }

        private async ValueTask ReadExactToAsync(MemoryStream destination, int count, CancellationToken cancellationToken)
        {
            while (count > 0)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (_offset >= _count)
                {
                    _count = await _stream.ReadAsync(_buffer.AsMemory(), cancellationToken).ConfigureAwait(false);
                    _offset = 0;
                    if (_count == 0)
                    {
                        throw new NetconfProtocolException(ChunkedEndedMessage);
                    }
                }
                var take = Math.Min(count, _count - _offset);
                destination.Write(_buffer, _offset, take);
                _offset += take;
                count -= take;
            }
        }

        private static string DecodeUtf8(byte[] buffer, int offset, int count)
        {
            try
            {
                return StrictUtf8.GetString(buffer, offset, count);
            }
            catch (DecoderFallbackException ex)
            {
                throw new NetconfProtocolException("The NETCONF message is not valid UTF-8.", ex);
            }
        }
    }

    internal static class NetconfFramingWriter
    {
        private const int MaxChunkSize = 64 * 1024;
        private static readonly byte[] EndChunks = Encoding.ASCII.GetBytes("\n##\n");
        private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

        internal static byte[] EncodeMessage(string message, NetconfFramingMode mode, int maxMessageSize = int.MaxValue)
        {
            if (string.IsNullOrEmpty(message))
            {
                throw new ArgumentException("A NETCONF message must not be empty.", nameof(message));
            }

            byte[] payload;
            try
            {
                payload = StrictUtf8.GetBytes(message);
            }
            catch (EncoderFallbackException ex)
            {
                throw new ArgumentException("The NETCONF message is not valid UTF-8.", nameof(message), ex);
            }
            if (payload.Length > maxMessageSize)
            {
                throw new ArgumentException($"The NETCONF message exceeds the maximum size of {maxMessageSize} bytes.", nameof(message));
            }
            if (mode == NetconfFramingMode.EndOfMessage && payload.AsSpan().IndexOf(NetconfFramingReader.EomDelimiter) >= 0)
            {
                throw new NetconfProtocolException("A NETCONF message must not contain the end-of-message delimiter.");
            }
            return payload;
        }

        internal static Task WriteMessageAsync(
            Stream stream,
            string message,
            NetconfFramingMode mode,
            CancellationToken cancellationToken
        ) =>
            WriteEncodedAsync(
                (buffer, token) => stream.WriteAsync(buffer, token).AsTask(),
                EncodeMessage(message, mode),
                mode,
                cancellationToken
            );

        internal static Task WriteMessageAsync(
            SshChannel channel,
            byte[] payload,
            NetconfFramingMode mode,
            CancellationToken cancellationToken
        ) =>
            WriteEncodedAsync(
                (buffer, token) => channel.WriteStandardInputAsync(buffer, token, CancellationToken.None),
                payload,
                mode,
                cancellationToken
            );

        private static async Task WriteEncodedAsync(
            Func<ReadOnlyMemory<byte>, CancellationToken, Task> write,
            byte[] payload,
            NetconfFramingMode mode,
            CancellationToken cancellationToken
        )
        {
            if (mode == NetconfFramingMode.EndOfMessage)
            {
                await write(payload, cancellationToken).ConfigureAwait(false);
                await write(NetconfFramingReader.EomDelimiter, cancellationToken).ConfigureAwait(false);
                return;
            }

            var offset = 0;
            while (offset < payload.Length)
            {
                var chunkLength = Math.Min(MaxChunkSize, payload.Length - offset);
                var header = Encoding.ASCII.GetBytes($"\n#{chunkLength}\n");
                await write(header, cancellationToken).ConfigureAwait(false);
                await write(payload.AsMemory(offset, chunkLength), cancellationToken).ConfigureAwait(false);
                offset += chunkLength;
            }
            await write(EndChunks, cancellationToken).ConfigureAwait(false);
        }
    }
}
