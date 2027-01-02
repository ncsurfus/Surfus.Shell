using System;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Surfus.Shell.Cisco.Exceptions;
using Surfus.Shell.Exceptions;

namespace Surfus.Shell.Cisco
{
    public static class CiscoExtensions
    {
        // Case-insensitive and line-anchored (RegexOptions.Multiline). Adjacent character sets never overlap,
        // so scans stay linear and '#', '>' or leading 'password' inside ordinary output lines cannot match.
        private const string PasswordOrPromptPattern =
            @"^[ \t]*(?<passwordPrompt>password(?:[ \t]*:)?[ \t]*)\r?$|^[^\r\n#>]*(?:(?<privileged>#)|(?<user>>))[ \t]*\r?$";

        public static async Task<CiscoTerminal> CiscoInitializeAndEnable(
            this SshTerminal terminal,
            string enablePassword,
            CancellationToken cancellationToken
        )
        {
            // Wait for the initial prompt; an empty read means the device closed the connection.
            var initialOutput = await terminal.ReadAsync(cancellationToken);
            if (string.IsNullOrEmpty(initialOutput))
            {
                throw new SshException("Connection closed before the initial prompt was received.");
            }

            // Get the prompt
            var prompt = await terminal.GetPromptAsync(cancellationToken);

            if (prompt.Groups["privileged"].Success)
            {
                await terminal.FixTerminalLength(prompt.Groups["fullPrompt"].Value, cancellationToken);
                return new CiscoTerminal
                {
                    Prompt = prompt.Groups["fullPrompt"].Value,
                    Name = prompt.Groups["hostname"].Value,
                    Mode = TerminalMode.Privileged,
                };
            }

            await terminal.GetEnableModeAsync(enablePassword, cancellationToken);

            prompt = await terminal.GetPromptAsync(cancellationToken);
            if (!prompt.Groups["privileged"].Success)
            {
                throw new SshRejectedEnable("Server did not reach privileged mode after enable.");
            }

            await terminal.FixTerminalLength(prompt.Groups["fullPrompt"].Value, cancellationToken);
            return new CiscoTerminal
            {
                Prompt = prompt.Groups["fullPrompt"].Value,
                Name = prompt.Groups["hostname"].Value,
                Mode = TerminalMode.Privileged,
            };
        }

        private const string PromptLinePattern = @"^\s?(?<fullPrompt>(?<hostname>[^>\#\s]+)((?<user>>)|(?<privileged>\#)))";

        private static async Task<Match> GetPromptAsync(this SshTerminal terminal, CancellationToken cancellationToken)
        {
            Match prompt;
            try
            {
                await terminal.WriteLineAsync("ab cdef", cancellationToken);
                var probe = await terminal
                    .ExpectRegexMatchAsync(
                        $@"^(?<echo>ab cdef)[ \t]*\r?$|{PromptLinePattern}[ \t]*\r?$",
                        RegexOptions.Multiline,
                        cancellationToken
                    )
                    .ConfigureAwait(false);
                if (probe.Groups["echo"].Success)
                {
                    await terminal.WriteAsync("a bcdef", cancellationToken);
                    prompt = await terminal
                        .ExpectRegexMatchAsync($@"{PromptLinePattern}\s*(?=a bcdef)", RegexOptions.Multiline, cancellationToken)
                        .ConfigureAwait(false);
                }
                else
                {
                    prompt = probe;
                }
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Exception ex)
            {
                throw new SshException("Failed to get prompt", ex);
            }

            try
            {
                await terminal.WriteLineAsync(cancellationToken);
                await terminal.ExpectAsync(prompt.Groups["fullPrompt"].Value, cancellationToken);
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Exception ex)
            {
                throw new SshException($"Failed to validate prompt: {prompt.Value}", ex);
            }

            return prompt;
        }

        private static async Task GetEnableModeAsync(this SshTerminal terminal, string enablePassword, CancellationToken cancellationToken)
        {
            // Attempt to get enable prompt
            await terminal.WriteLineAsync("enable", cancellationToken).ConfigureAwait(false);

            var regexOptions = RegexOptions.IgnoreCase | RegexOptions.Multiline;
            var enablePrompt = await terminal
                .ExpectRegexMatchAsync(PasswordOrPromptPattern, regexOptions, cancellationToken)
                .ConfigureAwait(false);

            // Server gave privileged prompt with no password.
            if (enablePrompt.Groups["privileged"].Success)
            {
                return;
            }

            // Server gave user prompt with no password.
            if (enablePrompt.Groups["user"].Success)
            {
                throw new SshRejectedEnable("Server refused to provide enable password prompt");
            }

            // Server gave us something else.
            if (!enablePrompt.Groups["passwordPrompt"].Success)
            {
                throw new SshRejectedEnable("Unknown Password Prompt");
            }

            // Write enable password
            await terminal.WriteLineAsync(enablePassword, cancellationToken).ConfigureAwait(false);

            // Skip a leading echoed password line, since a password ending in '#' or '>' looks like a prompt.
            // A real prompt is separately framed on a following line.
            var resultPattern =
                enablePassword.Length > 0
                    ? $@"\A(?<echoed>{Regex.Escape(enablePassword)}[ \t]*(?:\r\n|\r|\n))|(?<=\n){PasswordOrPromptPattern}"
                    : PasswordOrPromptPattern;

            while (true)
            {
                var enableResult = await terminal
                    .ExpectRegexMatchAsync(resultPattern, regexOptions, cancellationToken)
                    .ConfigureAwait(false);

                if (enableResult.Groups["echoed"].Success)
                {
                    continue;
                }

                if (enableResult.Groups["privileged"].Success)
                {
                    return;
                }

                if (enableResult.Groups["user"].Success)
                {
                    throw new SshRejectedEnable("Server rejected enable request and returned to user prompt");
                }

                if (enableResult.Groups["passwordPrompt"].Success)
                {
                    throw new SshRejectedEnable("Server rejected enable request and returned to password prompt");
                }
            }
        }

        internal static async Task FixTerminalLength(this SshTerminal terminal, string prompt, CancellationToken cancellationToken)
        {
            // Wait for the prompt, not the echo: the device echoes input first and may reject either command.
            await RunCommandToPromptAsync(terminal, "terminal length 0", prompt, cancellationToken).ConfigureAwait(false);
            await RunCommandToPromptAsync(terminal, "terminal pager 0", prompt, cancellationToken).ConfigureAwait(false);
        }

        private static async Task RunCommandToPromptAsync(
            SshTerminal terminal,
            string command,
            string prompt,
            CancellationToken cancellationToken
        )
        {
            await terminal.WriteLineAsync(command, cancellationToken).ConfigureAwait(false);
            // Consumes the echo, any command output or error text, and the prompt.
            await terminal.ExpectAsync(prompt, cancellationToken).ConfigureAwait(false);
        }
    }

    public class CiscoTerminal
    {
        public required string Prompt { get; init; }
        public required string Name { get; init; }
        public TerminalMode Mode { get; init; }
    }

    public enum TerminalMode
    {
        User,
        Privileged,
    }
}
