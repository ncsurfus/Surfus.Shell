using System;
using System.Collections.Generic;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Surfus.Shell.Network.Exceptions;

namespace Surfus.Shell.Network;

/// <summary>
/// A stateful CLI session over an <see cref="SshTerminal"/>, driven by a
/// <see cref="NetworkDeviceProfile"/>.
/// </summary>
public sealed class NetworkDeviceSession
{
    private readonly SshTerminal _terminal;
    private readonly NetworkDeviceProfile _profile;
    private readonly PromptMatcher _matcher;
    private readonly NetworkEnableProcedure? _enable;
    private readonly NetworkConfigurationProcedure? _configuration;
    private readonly string[] _pagingCommands;
    private readonly Regex[] _trailingPromptContextRegexes;
    private readonly SemaphoreSlim _commandGate = new(1, 1);
    private NetworkDevicePrompt _prompt = null!;
    private bool _faulted;

    private NetworkDeviceSession(SshTerminal terminal, NetworkDeviceProfile profile)
    {
        _terminal = terminal;
        _profile = profile;
        _enable = profile.EnableProcedure;
        _configuration = profile.ConfigurationProcedure;
        _matcher = new PromptMatcher(profile);

        var pagingCommands = profile.PagingSuppressionCommands ?? Array.Empty<string>();
        _pagingCommands = new string[pagingCommands.Count];
        for (var i = 0; i < pagingCommands.Count; i++)
        {
            var command = pagingCommands[i];
            NetworkCommandText.Validate(command, nameof(profile));
            _pagingCommands[i] = command;
        }

        var contextPatterns = profile.TrailingPromptContextPatterns ?? Array.Empty<string>();
        _trailingPromptContextRegexes = new Regex[contextPatterns.Count];
        for (var i = 0; i < contextPatterns.Count; i++)
        {
            var pattern = contextPatterns[i];
            if (string.IsNullOrWhiteSpace(pattern))
                throw new ArgumentException(
                    $"Profile '{profile.Name}' trailing prompt context patterns must be non-empty.",
                    nameof(profile)
                );

            try
            {
                _trailingPromptContextRegexes[i] = new Regex(pattern, PromptMatcher.PromptOptions, TimeSpan.FromSeconds(5));
            }
            catch (ArgumentException ex)
            {
                throw new ArgumentException(
                    $"Profile '{profile.Name}' has an invalid trailing prompt context pattern.",
                    nameof(profile),
                    ex
                );
            }
        }
    }

    /// <summary>The terminal driven by this session.</summary>
    public SshTerminal Terminal => _terminal;

    /// <summary>The profile that defines this session's prompts and CLI behavior.</summary>
    public NetworkDeviceProfile Profile => _profile;

    /// <summary>Current device prompt, updated after each command.</summary>
    public NetworkDevicePrompt Prompt => _prompt;

    /// <summary>Current CLI mode derived from <see cref="Prompt"/>.</summary>
    public NetworkDeviceMode Mode => _prompt.Mode;

    /// <summary>Current device hostname derived from <see cref="Prompt"/>.</summary>
    public string Hostname => _prompt.Hostname;

    /// <summary>
    /// Waits for the initial prompt, optionally enters privileged mode, and runs
    /// the profile's paging suppression commands.
    /// </summary>
    /// <remarks>
    /// A failed initialization can leave the terminal at an intermediate prompt.
    /// Treat the terminal as unusable after initialization throws and reconnect.
    /// </remarks>
    public static async Task<NetworkDeviceSession> InitializeAsync(
        SshTerminal terminal,
        NetworkDeviceProfile profile,
        NetworkDeviceOptions? options = null,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(terminal);
        ArgumentNullException.ThrowIfNull(profile);
        cancellationToken.ThrowIfCancellationRequested();

        var session = new NetworkDeviceSession(terminal, profile);
        await session.InitializeCoreAsync(options ?? new NetworkDeviceOptions(), cancellationToken).ConfigureAwait(false);
        return session;
    }

    /// <summary>
    /// Sends one command line and waits for the next prompt. The result output
    /// excludes the echoed command and prompt.
    /// </summary>
    public async Task<NetworkCommandResult> RunCommandAsync(string command, CancellationToken cancellationToken = default)
    {
        NetworkCommandText.Validate(command, nameof(command));
        cancellationToken.ThrowIfCancellationRequested();

        await _commandGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            EnsureUsable();
            return await RunCommandCoreAsync(command, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _commandGate.Release();
        }
    }

    /// <summary>
    /// Enters privileged mode using the profile's enable procedure. Returns the
    /// current prompt without sending anything when already privileged.
    /// </summary>
    /// <param name="enablePassword">
    /// Password to send when the device prompts for one. Pass <c>null</c> when the
    /// device does not ask for a password. Throws <see cref="InvalidOperationException"/>
    /// when the profile has no enable procedure or the session is in configuration mode.
    /// </param>
    /// <param name="cancellationToken">Token used to cancel the enable exchange.</param>
    public async Task<NetworkDevicePrompt> EnterPrivilegedModeAsync(
        string? enablePassword = null,
        CancellationToken cancellationToken = default
    )
    {
        var enable = _enable ?? throw new InvalidOperationException($"Profile '{_profile.Name}' does not define privileged mode support.");
        if (enablePassword != null)
            NetworkCommandText.ValidatePassword(enablePassword, nameof(enablePassword));

        cancellationToken.ThrowIfCancellationRequested();
        await _commandGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            EnsureUsable();
            return await EnterPrivilegedModeCoreAsync(enable, enablePassword, enablePassword is not null, cancellationToken)
                .ConfigureAwait(false);
        }
        finally
        {
            _commandGate.Release();
        }
    }

    /// <summary>
    /// Sends the profile's configuration enter command and requires the resulting
    /// prompt to be in configuration mode.
    /// </summary>
    /// <exception cref="InvalidOperationException">
    /// The profile has no configuration procedure or the session is already in configuration mode.
    /// </exception>
    /// <exception cref="NetworkDeviceException">The device did not enter configuration mode.</exception>
    public async Task<NetworkDevicePrompt> EnterConfigurationModeAsync(CancellationToken cancellationToken = default)
    {
        if (_configuration == null)
            throw new InvalidOperationException($"Profile '{_profile.Name}' does not define configuration mode support.");

        cancellationToken.ThrowIfCancellationRequested();
        await _commandGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            EnsureUsable();
            if (_prompt.Mode == NetworkDeviceMode.Configuration)
                throw new InvalidOperationException("Device is already in configuration mode.");

            await RunCommandCoreAsync(_configuration.EnterCommand, cancellationToken).ConfigureAwait(false);
            if (_prompt.Mode != NetworkDeviceMode.Configuration)
                throw new NetworkDeviceException($"Device did not enter configuration mode after '{_configuration.EnterCommand}'.");

            return _prompt;
        }
        finally
        {
            _commandGate.Release();
        }
    }

    /// <summary>
    /// Sends the profile's configuration exit command and requires the session to
    /// leave configuration mode.
    /// </summary>
    /// <exception cref="InvalidOperationException">
    /// The profile has no configuration procedure or the session is not in configuration mode.
    /// </exception>
    /// <exception cref="NetworkDeviceException">The device did not exit configuration mode.</exception>
    public async Task<NetworkDevicePrompt> ExitConfigurationModeAsync(CancellationToken cancellationToken = default)
    {
        if (_configuration == null)
            throw new InvalidOperationException($"Profile '{_profile.Name}' does not define configuration mode support.");

        cancellationToken.ThrowIfCancellationRequested();
        await _commandGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            EnsureUsable();
            if (_prompt.Mode != NetworkDeviceMode.Configuration)
                throw new InvalidOperationException("Device is not in configuration mode.");

            await RunCommandCoreAsync(_configuration.ExitCommand, cancellationToken).ConfigureAwait(false);
            if (_prompt.Mode == NetworkDeviceMode.Configuration)
                throw new NetworkDeviceException($"Device did not exit configuration mode after '{_configuration.ExitCommand}'.");

            return _prompt;
        }
        finally
        {
            _commandGate.Release();
        }
    }

    private async Task InitializeCoreAsync(NetworkDeviceOptions options, CancellationToken cancellationToken)
    {
        if (options.EnablePassword != null)
            NetworkCommandText.ValidatePassword(options.EnablePassword, nameof(options));

        _prompt = await WaitForPromptAsync(cancellationToken).ConfigureAwait(false);
        if (_prompt.Mode == NetworkDeviceMode.Configuration)
            throw new NetworkDeviceException("Device started in configuration mode. Exit configuration mode before initializing.");

        if (_prompt.Mode == NetworkDeviceMode.User && _enable != null)
            await EnterPrivilegedModeCoreAsync(_enable, options.EnablePassword, options.EnablePassword is not null, cancellationToken)
                .ConfigureAwait(false);

        if (options.SuppressPaging)
        {
            foreach (var command in _pagingCommands)
                await RunCommandCoreAsync(command, cancellationToken).ConfigureAwait(false);
        }
    }

    private async Task<NetworkCommandResult> RunCommandCoreAsync(string command, CancellationToken cancellationToken)
    {
        string text;
        PromptMatch? match = null;
        try
        {
            await _terminal.WriteLineAsync(command, cancellationToken).ConfigureAwait(false);
            (text, _) = await _terminal
                .ExpectMatchWithTextAsync(
                    value =>
                    {
                        match = _matcher.MatchPrompt(value);
                        return match?.Match;
                    },
                    cancellationToken
                )
                .ConfigureAwait(false);
            _prompt = _matcher.RequirePrompt(match!);
        }
        catch
        {
            MarkFaulted();
            throw;
        }

        var output = NormalizeOutput(text.Substring(0, match!.Match.Index), command);
        return new NetworkCommandResult(command, output, _matcher.FindError(output));
    }

    private async Task<NetworkDevicePrompt> WaitForPromptAsync(CancellationToken cancellationToken)
    {
        PromptMatch? match = null;
        await _terminal
            .ExpectMatchWithTextAsync(
                value =>
                {
                    match = _matcher.MatchPrompt(value);
                    return match?.Match;
                },
                cancellationToken
            )
            .ConfigureAwait(false);
        return _matcher.RequirePrompt(match!);
    }

    private async Task<NetworkDevicePrompt> EnterPrivilegedModeCoreAsync(
        NetworkEnableProcedure enable,
        string? enablePassword,
        bool passwordProvided,
        CancellationToken cancellationToken
    )
    {
        if (_prompt.Mode == NetworkDeviceMode.Privileged)
            return _prompt;
        if (_prompt.Mode == NetworkDeviceMode.Configuration)
            throw new InvalidOperationException("Exit configuration mode before entering privileged mode.");

        var resultPrompt = await SendEnableInputAsync(enable.Command, null, cancellationToken).ConfigureAwait(false);
        if (resultPrompt != null)
        {
            _prompt = resultPrompt;
            if (_prompt.Mode == NetworkDeviceMode.Privileged)
                return _prompt;

            throw new NetworkEnableRejectedException("Device rejected the enable request.");
        }

        if (!passwordProvided)
        {
            MarkFaulted();
            throw new NetworkEnableRejectedException("Device requested an enable password, but no enable password was provided.");
        }

        var echoGuardPassword = string.IsNullOrEmpty(enablePassword) ? null : enablePassword;
        resultPrompt = await SendEnableInputAsync(enablePassword!, echoGuardPassword, cancellationToken).ConfigureAwait(false);
        if (resultPrompt != null)
        {
            _prompt = resultPrompt;
            if (_prompt.Mode == NetworkDeviceMode.Privileged)
                return _prompt;

            throw new NetworkEnableRejectedException("Device rejected the enable password.");
        }

        MarkFaulted();
        throw new NetworkEnableRejectedException("Device rejected the enable password.");
    }

    private async Task<NetworkDevicePrompt?> SendEnableInputAsync(
        string input,
        string? echoGuardPassword,
        CancellationToken cancellationToken
    )
    {
        try
        {
            PromptMatch? match = null;
            await _terminal.WriteLineAsync(input, cancellationToken).ConfigureAwait(false);
            await _terminal
                .ExpectMatchWithTextAsync(
                    text =>
                    {
                        match = _matcher.MatchPrompt(
                            text,
                            includePasswordPrompt: true,
                            acceptMatch: echoGuardPassword == null
                                ? null
                                : (value, candidate) => !IsLeadingEchoMatch(value, candidate, echoGuardPassword)
                        );
                        return match?.Match;
                    },
                    cancellationToken
                )
                .ConfigureAwait(false);
            if (match != null)
            {
                if (match.IsPasswordPrompt)
                    return null;
                return _matcher.RequirePrompt(match);
            }
            throw new NetworkDeviceException("Device output did not match an enable prompt or password prompt.");
        }
        catch
        {
            MarkFaulted();
            throw;
        }
    }

    private static bool IsLeadingEchoMatch(string text, Match match, string password)
    {
        for (var i = 0; i < match.Index; i++)
        {
            if (text[i] is not (' ' or '\t'))
                return false;
        }

        var candidate = match.Value.TrimStart(' ', '\t').TrimEnd('\r');
        return candidate.Length > 0 && password.StartsWith(candidate, StringComparison.Ordinal);
    }

    private string NormalizeOutput(string raw, string command)
    {
        var text = raw.TrimStart('\r', '\n');
        var lineEnd = text.IndexOfAny(['\r', '\n']);
        if (lineEnd >= 0)
        {
            var firstLine = text.Substring(0, lineEnd).Trim();
            if (string.Equals(firstLine, command.Trim(), StringComparison.Ordinal))
            {
                var index = lineEnd;
                while (index < text.Length && (text[index] == '\r' || text[index] == '\n'))
                    index++;
                text = text.Substring(index);
            }
        }
        else if (string.Equals(text.Trim(), command.Trim(), StringComparison.Ordinal))
        {
            return string.Empty;
        }

        return StripTrailingPromptContext(text.Trim('\r', '\n'));
    }

    private string StripTrailingPromptContext(string text)
    {
        while (text.Length > 0)
        {
            var lineStart = text.LastIndexOfAny(['\r', '\n']) + 1;
            var line = text.Substring(lineStart);
            var matched = false;
            foreach (var regex in _trailingPromptContextRegexes)
            {
                if (regex.IsMatch(line))
                {
                    matched = true;
                    break;
                }
            }

            if (!matched)
                break;

            text = text.Substring(0, lineStart).TrimEnd('\r', '\n');
        }

        return text;
    }

    private void MarkFaulted() => _faulted = true;

    private void EnsureUsable()
    {
        if (_faulted)
            throw new NetworkDeviceException(
                "The network device session is no longer synchronized after an earlier failure. Reconnect the terminal before continuing."
            );
    }
}
