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

namespace Surfus.Shell
{
    /// <summary>
    /// Text-oriented terminal helpers, including asynchronous expect matching.
    /// </summary>
    /// <remarks>
    /// Expect calls buffer bytes read from <see cref="SshTerminal.StandardOutput"/> on the terminal instance:
    /// decoded text after a match and incomplete UTF-8 sequences remain there for the next call.
    /// The matcher owns <see cref="SshTerminal.StandardOutput"/> while it is in use. Direct reads from
    /// <see cref="SshTerminal.StandardOutput"/> bypass this buffer, so do not overlap direct reads with expect
    /// calls or run concurrent readers on the same terminal: bytes already buffered can be skipped, reordered,
    /// or lost.
    /// </remarks>
    public static class SshTerminalExtensions
    {
        // Match input is bounded in UTF-16 code units of decoded text so a device that never sends the expected text
        // cannot grow memory or match work forever. One read chunk may extend past this before the match is evaluated.
        private const int MaxAccumulatedTextLength = 128 * 1024;
        private const int ReadBufferSize = 4096;
        private static readonly TimeSpan RegexMatchTimeout = TimeSpan.FromSeconds(5);

        // Bytes already read from the stream but not yet consumed by a previous read/expect call.
        // Keyed per terminal so it survives across calls without adding state to SshTerminal.
        private static readonly ConditionalWeakTable<SshTerminal, PendingBuffer> PendingBuffers = new();

        private sealed class PendingBuffer
        {
            private readonly object _gate = new();
            private byte[] _bytes = Array.Empty<byte>();

            // Assumes one reader per terminal at a time; guard the whole call if concurrent readers appear.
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
                // Never encode starting on the low half of a surrogate pair; that would rewrite it as U+FFFD.
                if (textIndex > 0 && textIndex < _text.Length && SplitsSurrogatePair(_text[textIndex - 1], _text[textIndex]))
                    textIndex++;
                var remaining = Encoding.UTF8.GetBytes(_text.ToString(textIndex, _text.Length - textIndex));
                if (_tail.Count == 0)
                    return remaining;
                var result = new byte[remaining.Length + _tail.Count];
                remaining.CopyTo(result, 0);
                _tail.CopyTo(result, remaining.Length);
                return result;
            }

            // Decodes incomplete trailing bytes as replacement characters at end of stream.
            public void Flush()
            {
                if (_tail.Count > 0)
                {
                    _text.Append(Encoding.UTF8.GetString(_tail.ToArray()));
                    _tail.Clear();
                }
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

        private static PendingBuffer GetPending(SshTerminal terminal) => PendingBuffers.GetValue(terminal, static _ => new PendingBuffer());

        private static bool SplitsSurrogatePair(char previous, char next) => char.IsHighSurrogate(previous) && char.IsLowSurrogate(next);

        private static int NormalizeMatchEnd(string text, int end) =>
            end > 0 && end < text.Length && SplitsSurrogatePair(text[end - 1], text[end]) ? end + 1 : end;

        /// <summary>
        /// Reads terminal output until <paramref name="plainText"/> appears, returning all text from the
        /// start of pending output through the end of the match.
        /// </summary>
        /// <remarks>
        /// Text received after the match and any incomplete UTF-8 bytes remain buffered on the terminal
        /// and are consumed by the next expect call. Bytes received before cancellation or end of stream
        /// are also kept buffered. Incomplete UTF-8 bytes at end of stream decode as U+FFFD before the final
        /// match attempt.
        /// <para />
        /// The limit is 131,072 UTF-16 code units (128 KiB) of decoded accumulated text, not raw bytes. A match
        /// whose end is at or before that limit succeeds even if the read that completed it extended past the
        /// limit, and output after the match is still retained once for the next call. If no match ends within
        /// the limit, or unmatched text grows past it, the call throws <see cref="SshException"/> and discards
        /// the accumulated unmatched text. Match ends follow Unicode scalar boundaries: if a match ends between
        /// a high and low UTF-16 surrogate, the complete surrogate pair is consumed and included in the returned
        /// text so trailing output never rewrites an unpaired surrogate as U+FFFD.
        /// <para />
        /// The matcher owns <see cref="SshTerminal.StandardOutput"/> while in use. Direct reads from
        /// <see cref="SshTerminal.StandardOutput"/> bypass this buffer; do not overlap direct reads with expect
        /// calls or run concurrent readers on the same terminal.
        /// </remarks>
        /// <exception cref="EndOfStreamException">The terminal closed before the text was received.</exception>
        /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was canceled.</exception>
        /// <exception cref="SshException">Accumulated output exceeded the matcher limit.</exception>
        public static async Task<string> ExpectAsync(this SshTerminal terminal, string plainText, CancellationToken cancellationToken)
        {
            ArgumentNullException.ThrowIfNull(terminal);
            ArgumentNullException.ThrowIfNull(plainText);
            cancellationToken.ThrowIfCancellationRequested();

            var pending = GetPending(terminal);
            var decoded = new DecodedBuffer(pending.Take());
            var buf = new byte[ReadBufferSize];
            var atEnd = false;
            var discardPending = false;
            try
            {
                while (true)
                {
                    var text = decoded.Text;
                    var index = text.IndexOf(plainText, StringComparison.Ordinal);
                    if (index != -1)
                    {
                        var end = NormalizeMatchEnd(text, index + plainText.Length);
                        if (end > MaxAccumulatedTextLength)
                        {
                            discardPending = true;
                            throw new SshException("Terminal output exceeded the maximum buffer size while expecting text.");
                        }
                        pending.Put(decoded.RemainingBytes(end));
                        return text.Substring(0, end);
                    }
                    if (text.Length > MaxAccumulatedTextLength)
                    {
                        discardPending = true;
                        throw new SshException("Terminal output exceeded the maximum buffer size while expecting text.");
                    }
                    if (atEnd)
                        throw new EndOfStreamException("Connection closed before expected data was received");

                    cancellationToken.ThrowIfCancellationRequested();
                    var n = await terminal.StandardOutput.ReadAsync(buf, 0, buf.Length, cancellationToken).ConfigureAwait(false);
                    if (n == 0)
                    {
                        decoded.Flush();
                        atEnd = true;
                    }
                    else
                    {
                        decoded.Append(buf.AsSpan(0, n));
                    }
                }
            }
            catch
            {
                // Drop flood data that broke the cap so later reads on this terminal are not poisoned by it.
                if (!discardPending)
                    pending.Put(decoded.RemainingBytes(0));
                throw;
            }
        }

        /// <summary>
        /// Reads terminal output until <paramref name="regexText"/> matches, returning the match.
        /// </summary>
        /// <remarks>
        /// Text after the match and any incomplete UTF-8 bytes remain buffered on the terminal for the
        /// next expect call. Bytes received before cancellation or end of stream are also kept buffered.
        /// Incomplete UTF-8 bytes at end of stream decode as U+FFFD before the final match attempt.
        /// <para />
        /// Regexes run against the accumulated decoded prefix received so far, not complete lines. End anchors
        /// and zero-width matches can succeed before the rest of a line or trailing output arrives; use an
        /// explicit delimiter that appears only when the expected output is complete.
        /// <para />
        /// The limit is 131,072 UTF-16 code units (128 KiB) of decoded accumulated text, not raw bytes. A match
        /// whose end is at or before that limit succeeds even if the read that completed it extended past the
        /// limit, and output after the match is still retained once for the next call. If no match ends within
        /// the limit, or unmatched text grows past it, the call throws <see cref="SshException"/> and discards
        /// the accumulated unmatched text. Pattern matching has a fixed timeout; a timeout throws a sanitized
        /// <see cref="SshException"/> without the regex input or pattern and discards the timed-out prefix.
        /// Match ends follow Unicode scalar boundaries: if a regex match ends between a high and low UTF-16
        /// surrogate, the complete surrogate pair is consumed before buffering trailing output so an unpaired
        /// trailing surrogate is never rewritten as U+FFFD; the returned Match still reports the regex match.
        /// <para />
        /// The matcher owns <see cref="SshTerminal.StandardOutput"/> while in use. Direct reads from
        /// <see cref="SshTerminal.StandardOutput"/> bypass this buffer; do not overlap direct reads with expect
        /// calls or run concurrent readers on the same terminal.
        /// </remarks>
        /// <exception cref="EndOfStreamException">The terminal closed before a match was found.</exception>
        /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was canceled.</exception>
        /// <exception cref="SshException">Accumulated output exceeded the matcher limit or pattern matching timed out.</exception>
        public static Task<Match> ExpectRegexMatchAsync(this SshTerminal terminal, string regexText, CancellationToken cancellationToken) =>
            terminal.ExpectRegexMatchAsync(regexText, RegexOptions.None, cancellationToken);

        /// <summary>
        /// Reads terminal output until <paramref name="regexText"/> matches using <paramref name="regexOptions"/>,
        /// returning the match.
        /// </summary>
        /// <remarks>
        /// Text after the match and any incomplete UTF-8 bytes remain buffered on the terminal for the
        /// next expect call. Bytes received before cancellation or end of stream are also kept buffered.
        /// Incomplete UTF-8 bytes at end of stream decode as U+FFFD before the final match attempt.
        /// <para />
        /// Regexes run against the accumulated decoded prefix received so far, not complete lines. End anchors
        /// and zero-width matches can succeed before the rest of a line or trailing output arrives; use an
        /// explicit delimiter that appears only when the expected output is complete.
        /// <para />
        /// The limit is 131,072 UTF-16 code units (128 KiB) of decoded accumulated text, not raw bytes. A match
        /// whose end is at or before that limit succeeds even if the read that completed it extended past the
        /// limit, and output after the match is still retained once for the next call. If no match ends within
        /// the limit, or unmatched text grows past it, the call throws <see cref="SshException"/> and discards
        /// the accumulated unmatched text. Pattern matching has a fixed timeout; a timeout throws a sanitized
        /// <see cref="SshException"/> without the regex input or pattern and discards the timed-out prefix.
        /// Match ends follow Unicode scalar boundaries: if a regex match ends between a high and low UTF-16
        /// surrogate, the complete surrogate pair is consumed before buffering trailing output so an unpaired
        /// trailing surrogate is never rewritten as U+FFFD; the returned Match still reports the regex match.
        /// <para />
        /// The matcher owns <see cref="SshTerminal.StandardOutput"/> while in use. Direct reads from
        /// <see cref="SshTerminal.StandardOutput"/> bypass this buffer; do not overlap direct reads with expect
        /// calls or run concurrent readers on the same terminal.
        /// </remarks>
        /// <exception cref="EndOfStreamException">The terminal closed before a match was found.</exception>
        /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was canceled.</exception>
        /// <exception cref="SshException">Accumulated output exceeded the matcher limit or pattern matching timed out.</exception>
        public static async Task<Match> ExpectRegexMatchAsync(
            this SshTerminal terminal,
            string regexText,
            RegexOptions regexOptions,
            CancellationToken cancellationToken
        )
        {
            var result = await terminal.ExpectRegexMatchWithTextAsync(regexText, regexOptions, cancellationToken).ConfigureAwait(false);
            return result.Match;
        }

        internal static Task<(string Text, Match Match)> ExpectRegexMatchWithTextAsync(
            this SshTerminal terminal,
            string regexText,
            RegexOptions regexOptions,
            CancellationToken cancellationToken,
            Func<string, Match, bool>? acceptMatch = null
        )
        {
            ArgumentNullException.ThrowIfNull(terminal);
            ArgumentNullException.ThrowIfNull(regexText);
            cancellationToken.ThrowIfCancellationRequested();

            var regex = new Regex(regexText, regexOptions, RegexMatchTimeout);
            return terminal.ExpectMatchWithTextAsync(
                text =>
                {
                    var match = regex.Match(text);
                    return match.Success && (acceptMatch == null || acceptMatch(text, match)) ? match : null;
                },
                cancellationToken
            );
        }

        internal static async Task<(string Text, Match Match)> ExpectMatchWithTextAsync(
            this SshTerminal terminal,
            Func<string, Match?> findMatch,
            CancellationToken cancellationToken
        )
        {
            ArgumentNullException.ThrowIfNull(terminal);
            ArgumentNullException.ThrowIfNull(findMatch);
            cancellationToken.ThrowIfCancellationRequested();

            var pending = GetPending(terminal);
            var decoded = new DecodedBuffer(pending.Take());
            var buf = new byte[ReadBufferSize];
            var atEnd = false;
            var discardPending = false;
            try
            {
                while (true)
                {
                    var text = decoded.Text;
                    var match = findMatch(text);
                    if (match is { Success: true })
                    {
                        var end = NormalizeMatchEnd(text, match.Index + match.Length);
                        if (end > MaxAccumulatedTextLength)
                        {
                            discardPending = true;
                            throw new SshException("Terminal output exceeded the maximum buffer size while matching a pattern.");
                        }
                        pending.Put(decoded.RemainingBytes(end));
                        return (text.Substring(0, end), match);
                    }
                    if (text.Length > MaxAccumulatedTextLength)
                    {
                        discardPending = true;
                        throw new SshException("Terminal output exceeded the maximum buffer size while matching a pattern.");
                    }
                    if (atEnd)
                        throw new EndOfStreamException("Connection closed before expected data was received");

                    cancellationToken.ThrowIfCancellationRequested();
                    var n = await terminal.StandardOutput.ReadAsync(buf, 0, buf.Length, cancellationToken).ConfigureAwait(false);
                    if (n == 0)
                    {
                        decoded.Flush();
                        atEnd = true;
                    }
                    else
                    {
                        decoded.Append(buf.AsSpan(0, n));
                    }
                }
            }
            catch (RegexMatchTimeoutException)
            {
                // Do not restore the timed-out prefix; retrying it would repeat the same expensive match.
                throw new SshException("Timed out while matching terminal output.");
            }
            catch
            {
                if (!discardPending)
                    pending.Put(decoded.RemainingBytes(0));
                throw;
            }
        }

        internal static async Task<string> ReadAsync(this SshTerminal terminal, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var pending = GetPending(terminal);
            var decoded = new DecodedBuffer(pending.Take());
            var buf = new byte[ReadBufferSize];
            try
            {
                if (decoded.Text.Length == 0)
                {
                    while (true)
                    {
                        var n = await terminal.StandardOutput.ReadAsync(buf, 0, buf.Length, cancellationToken).ConfigureAwait(false);
                        if (n == 0)
                        {
                            decoded.Flush();
                            return decoded.Text;
                        }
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

        internal static async Task WriteAsync(this SshTerminal terminal, string text, CancellationToken cancellationToken)
        {
            var bytes = Encoding.UTF8.GetBytes(text);
            await terminal.StandardInput.WriteAsync(bytes, 0, bytes.Length, cancellationToken).ConfigureAwait(false);
        }

        internal static Task WriteLineAsync(this SshTerminal terminal, string text, CancellationToken cancellationToken) =>
            terminal.WriteAsync(text + "\n", cancellationToken);

        internal static Task WriteLineAsync(this SshTerminal terminal, CancellationToken cancellationToken) =>
            terminal.WriteAsync("\n", cancellationToken);
    }
}
