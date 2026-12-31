using System;
using System.IO;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace Surfus.Shell.Cisco
{
    /// <summary>
    /// Text-oriented convenience methods for SshTerminal, built on top of the stream API.
    /// </summary>
    internal static class TerminalExtensions
    {
        // Bytes already read from the stream but not yet consumed by a previous read/expect call.
        // Keyed per terminal so it survives across calls without adding state to SshTerminal.
        private static readonly ConditionalWeakTable<SshTerminal, PendingBuffer> PendingBuffers = new();

        private sealed class PendingBuffer
        {
            private readonly object _gate = new();
            private string _text = string.Empty;

            // shortcut: assumes one reader per terminal at a time; guard the whole call if concurrent readers appear.
            public string Take()
            {
                lock (_gate)
                {
                    var text = _text;
                    _text = string.Empty;
                    return text;
                }
            }

            public void Put(string text)
            {
                if (text.Length == 0)
                    return;
                lock (_gate)
                {
                    _text = text + _text;
                }
            }
        }

        private static PendingBuffer GetPending(SshTerminal terminal) =>
            PendingBuffers.GetValue(terminal, static _ => new PendingBuffer());

        public static async Task<string> ReadAsync(this SshTerminal terminal, CancellationToken cancellationToken)
        {
            var pending = GetPending(terminal);
            var buffered = pending.Take();
            if (buffered.Length > 0)
                return buffered;

            var buf = new byte[4096];
            var n = await terminal.StandardOutput.ReadAsync(buf, 0, buf.Length, cancellationToken).ConfigureAwait(false);
            return Encoding.UTF8.GetString(buf, 0, n);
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
            var sb = new StringBuilder(pending.Take());
            var buf = new byte[4096];
            try
            {
                int index;
                while ((index = sb.ToString().IndexOf(plainText, StringComparison.Ordinal)) == -1)
                {
                    var n = await terminal.StandardOutput.ReadAsync(buf, 0, buf.Length, cancellationToken).ConfigureAwait(false);
                    if (n == 0)
                        throw new EndOfStreamException("Connection closed before expected data was received");
                    sb.Append(Encoding.UTF8.GetString(buf, 0, n));
                }
                var text = sb.ToString();
                index += plainText.Length;
                pending.Put(text.Substring(index));
                return text.Substring(0, index);
            }
            catch
            {
                pending.Put(sb.ToString());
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
            var sb = new StringBuilder(pending.Take());
            var buf = new byte[4096];
            try
            {
                Match match;
                while (!(match = Regex.Match(sb.ToString(), regexText, regexOptions)).Success)
                {
                    var n = await terminal.StandardOutput.ReadAsync(buf, 0, buf.Length, cancellationToken).ConfigureAwait(false);
                    if (n == 0)
                        throw new EndOfStreamException("Connection closed before expected data was received");
                    sb.Append(Encoding.UTF8.GetString(buf, 0, n));
                }
                var text = sb.ToString();
                pending.Put(text.Substring(match.Index + match.Length));
                return match;
            }
            catch
            {
                pending.Put(sb.ToString());
                throw;
            }
        }
    }
}
