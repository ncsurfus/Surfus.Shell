using System;
using System.Buffers;
using System.Collections.Generic;
using System.IO;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Surfus.Shell.Exceptions;

namespace Surfus.Shell.Cisco
{
    /// <summary>
    /// Text-oriented convenience methods for SshTerminal, built on top of the stream API.
    /// </summary>
    internal static class TerminalExtensions
    {
        // Bound accumulated output so a device that never sends the expected text cannot grow memory or match work forever.
        private const int MaxAccumulatedLength = 128 * 1024;
        private static readonly TimeSpan RegexMatchTimeout = TimeSpan.FromSeconds(5);

        // Bytes already read from the stream but not yet consumed by a previous read/expect call.
        // Keyed per terminal so it survives across calls without adding state to SshTerminal.
        private static readonly ConditionalWeakTable<SshTerminal, PendingBuffer> PendingBuffers = new();

        private sealed class PendingBuffer
        {
            private readonly object _gate = new();
            private byte[] _bytes = Array.Empty<byte>();

            // shortcut: assumes one reader per terminal at a time; guard the whole call if concurrent readers appear.
            public byte[] Take()
            {
                lock (_gate)
                {
                    var bytes = _bytes;
                    _bytes = Array.Empty<byte>();
                    return bytes;
                }
            }

            public void Put(ReadOnlySpan<byte> bytes)
            {
                if (bytes.Length == 0)
                    return;
                lock (_gate)
                {
                    var combined = new byte[bytes.Length + _bytes.Length];
                    bytes.CopyTo(combined);
                    _bytes.CopyTo(combined.AsSpan(bytes.Length));
                    _bytes = combined;
                }
            }
        }

        // Accumulates decoded text for one call. Bytes of an incomplete UTF-8 sequence stay in _tail
        // until the next read completes them, so a character split across reads decodes intact.
        private sealed class DecodedBuffer
        {
            private readonly StringBuilder _text = new();
            private readonly List<byte> _tail = new();

            public DecodedBuffer(byte[] pending)
            {
                Append(pending);
            }

            public string Text => _text.ToString();

            public void Append(ReadOnlySpan<byte> bytes)
            {
                if (_tail.Count > 0)
                {
                    var combined = new byte[_tail.Count + bytes.Length];
                    _tail.CopyTo(combined);
                    bytes.CopyTo(combined.AsSpan(_tail.Count));
                    bytes = combined;
                }
                var consumed = Decode(bytes);
                _tail.Clear();
                for (var i = consumed; i < bytes.Length; i++)
                    _tail.Add(bytes[i]);
            }

            // Raw bytes after a text position: the remaining decoded text plus any incomplete sequence.
            public byte[] RemainingBytes(int textIndex)
            {
                var remaining = Encoding.UTF8.GetBytes(_text.ToString(textIndex, _text.Length - textIndex));
                if (_tail.Count == 0)
                    return remaining;
                var result = new byte[remaining.Length + _tail.Count];
                remaining.CopyTo(result, 0);
                _tail.CopyTo(result, remaining.Length);
                return result;
            }

            // Decodes incomplete trailing bytes as replacement characters at end of stream.
            public string Flush()
            {
                if (_tail.Count > 0)
                {
                    _text.Append(Encoding.UTF8.GetString(_tail.ToArray()));
                    _tail.Clear();
                }
                return _text.ToString();
            }

            private int Decode(ReadOnlySpan<byte> bytes)
            {
                var consumed = 0;
                Span<char> chars = stackalloc char[2];
                while (consumed < bytes.Length)
                {
                    var status = Rune.DecodeFromUtf8(bytes.Slice(consumed), out var rune, out var bytesNeeded);
                    if (status == OperationStatus.NeedMoreData)
                        break;
                    if (status == OperationStatus.InvalidData)
                    {
                        _text.Append('\uFFFD');
                        consumed += Math.Max(bytesNeeded, 1);
                        continue;
                    }
                    var charCount = rune.EncodeToUtf16(chars);
                    _text.Append(chars.Slice(0, charCount));
                    consumed += bytesNeeded;
                }
                return consumed;
            }
        }

        private static PendingBuffer GetPending(SshTerminal terminal) =>
            PendingBuffers.GetValue(terminal, static _ => new PendingBuffer());

        public static async Task<string> ReadAsync(this SshTerminal terminal, CancellationToken cancellationToken)
        {
            var pending = GetPending(terminal);
            var decoded = new DecodedBuffer(pending.Take());
            var buf = new byte[4096];
            try
            {
                if (decoded.Text.Length == 0)
                {
                    while (true)
                    {
                        var n = await terminal.StandardOutput.ReadAsync(buf, 0, buf.Length, cancellationToken).ConfigureAwait(false);
                        if (n == 0)
                            return decoded.Flush();
                        decoded.Append(buf.AsSpan(0, n));
                        if (decoded.Text.Length > 0)
                            break;
                    }
                }
                var text = decoded.Text;
                pending.Put(decoded.RemainingBytes(text.Length));
                return text;
            }
            catch
            {
                pending.Put(decoded.RemainingBytes(0));
                throw;
            }
        }

        public static async Task WriteAsync(this SshTerminal terminal, string text, CancellationToken cancellationToken)
        {
            var bytes = Encoding.UTF8.GetBytes(text);
            await terminal.StandardInput.WriteAsync(bytes, 0, bytes.Length, cancellationToken).ConfigureAwait(false);
        }

        public static Task WriteLineAsync(this SshTerminal terminal, string text, CancellationToken cancellationToken) =>
            terminal.WriteAsync(text + "\n", cancellationToken);

        public static Task WriteLineAsync(this SshTerminal terminal, CancellationToken cancellationToken) =>
            terminal.WriteAsync("\n", cancellationToken);

        public static async Task<string> ExpectAsync(this SshTerminal terminal, string plainText, CancellationToken cancellationToken)
        {
            var pending = GetPending(terminal);
            var decoded = new DecodedBuffer(pending.Take());
            var buf = new byte[4096];
            var overLimit = false;
            try
            {
                int index;
                while ((index = decoded.Text.IndexOf(plainText, StringComparison.Ordinal)) == -1)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    var n = await terminal.StandardOutput.ReadAsync(buf, 0, buf.Length, cancellationToken).ConfigureAwait(false);
                    if (n == 0)
                        throw new EndOfStreamException("Connection closed before expected data was received");
                    decoded.Append(buf.AsSpan(0, n));
                    if (decoded.Text.Length > MaxAccumulatedLength)
                    {
                        overLimit = true;
                        throw new SshException("Terminal output exceeded the maximum buffer size while expecting text.");
                    }
                }
                var text = decoded.Text;
                index += plainText.Length;
                pending.Put(decoded.RemainingBytes(index));
                return text.Substring(0, index);
            }
            catch
            {
                // Drop flood data that broke the cap so later reads on this terminal are not poisoned by it.
                if (!overLimit)
                    pending.Put(decoded.RemainingBytes(0));
                throw;
            }
        }

        public static async Task<Match> ExpectRegexMatchAsync(
            this SshTerminal terminal,
            string regexText,
            CancellationToken cancellationToken
        ) => await terminal.ExpectRegexMatchAsync(regexText, RegexOptions.None, cancellationToken).ConfigureAwait(false);

        public static async Task<Match> ExpectRegexMatchAsync(
            this SshTerminal terminal,
            string regexText,
            RegexOptions regexOptions,
            CancellationToken cancellationToken
        )
        {
            var pending = GetPending(terminal);
            var decoded = new DecodedBuffer(pending.Take());
            var buf = new byte[4096];
            var regex = new Regex(regexText, regexOptions, RegexMatchTimeout);
            var discardPending = false;
            try
            {
                Match match;
                while (!(match = regex.Match(decoded.Text)).Success)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    var n = await terminal.StandardOutput.ReadAsync(buf, 0, buf.Length, cancellationToken).ConfigureAwait(false);
                    if (n == 0)
                        throw new EndOfStreamException("Connection closed before expected data was received");
                    decoded.Append(buf.AsSpan(0, n));
                    if (decoded.Text.Length > MaxAccumulatedLength)
                    {
                        discardPending = true;
                        throw new SshException("Terminal output exceeded the maximum buffer size while matching a pattern.");
                    }
                }
                pending.Put(decoded.RemainingBytes(match.Index + match.Length));
                return match;
            }
            catch (RegexMatchTimeoutException ex)
            {
                throw new SshException("Timed out while matching terminal output.", ex);
            }
            catch
            {
                if (!discardPending)
                    pending.Put(decoded.RemainingBytes(0));
                throw;
            }
        }
    }
}
