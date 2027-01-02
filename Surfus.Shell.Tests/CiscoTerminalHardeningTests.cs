using System.Diagnostics;
using System.Reflection;
using System.Text;
using System.Text.RegularExpressions;
using Surfus.Shell.Cisco;
using Surfus.Shell.Cisco.Exceptions;
using Surfus.Shell.Exceptions;
using Surfus.Shell.Messages;
using Surfus.Shell.Messages.Channel;

namespace Surfus.Shell.Tests;

public class CiscoTerminalHardeningTests
{
    private const string EnablePassword = "s3cr3t-enable-pass";

    [Fact]
    public async Task CiscoInitializeAndEnable_FloodAfterPasswordWithCancelledToken_StopsQuickly()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var device = new FakeDevice(channel) { FloodInsteadOfResponse = Enumerable.Repeat((byte)'a', 64 * 1024).ToArray() };
        device.Greet();
        await using var terminal = new SshTerminal(channel);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));

        var init = terminal.CiscoInitializeAndEnable(EnablePassword, cts.Token);
        await device.PasswordPromptSent.Task.WaitAsync(TimeSpan.FromSeconds(2));
        var sw = Stopwatch.StartNew();
        cts.CancelAfter(TimeSpan.FromMilliseconds(50));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => init.WaitAsync(TimeSpan.FromSeconds(5)));
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(2), $"Cancellation took {sw.Elapsed.TotalSeconds:F2}s");
    }

    [Fact]
    public void PasswordOrPromptPattern_LinearOnWhitespaceAndLineBreakFloods()
    {
        var field = typeof(CiscoExtensions).GetField("PasswordOrPromptPattern", BindingFlags.NonPublic | BindingFlags.Static)!;
        var pattern = (string)field.GetRawConstantValue()!;
        var options = RegexOptions.IgnoreCase | RegexOptions.Multiline;

        var whitespaceFlood = new string(' ', 120_000) + "x";
        var lineBreakFlood = string.Concat(Enumerable.Repeat("\n ", 10_000)) + "x";

        Assert.False(Regex.Match(whitespaceFlood, pattern, options, TimeSpan.FromSeconds(1)).Success);
        Assert.False(Regex.Match(lineBreakFlood, pattern, options, TimeSpan.FromSeconds(1)).Success);
    }

    [Theory]
    [InlineData("Password: ", true)]
    [InlineData("password: ", true)]
    [InlineData("Password:", true)]
    [InlineData("PASSWORD: ", true)]
    [InlineData("Password authentication failed\r\nRouter> ", false)]
    [InlineData("passwords are required for enable\r\nRouter> ", false)]
    public void PasswordOrPromptPattern_MatchesOnlyPasswordPromptsNotBannerText(string input, bool expectedPasswordPrompt)
    {
        var field = typeof(CiscoExtensions).GetField("PasswordOrPromptPattern", BindingFlags.NonPublic | BindingFlags.Static)!;
        var pattern = (string)field.GetRawConstantValue()!;
        var options = RegexOptions.IgnoreCase | RegexOptions.Multiline;

        var match = Regex.Match(input, pattern, options, TimeSpan.FromSeconds(1));

        Assert.Equal(expectedPasswordPrompt, match.Groups["passwordPrompt"].Success);
    }

    [Fact]
    public async Task CiscoInitializeAndEnable_PasswordBannerLineBeforeUserPrompt_DoesNotSendPassword()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var device = new FakeDevice(channel) { EnableBannerInsteadOfPassword = "\r\nPassword authentication failed\r\nRouter>" };
        device.Greet();
        await using var terminal = new SshTerminal(channel);

        await Assert.ThrowsAsync<SshRejectedEnable>(() => terminal.CiscoInitializeAndEnable(EnablePassword, Timeout()));

        Assert.DoesNotContain(EnablePassword, device.ReceivedLines);
        Assert.False(device.Privileged);
    }

    [Fact]
    public async Task ExpectAsync_OverLimitFlood_DoesNotPoisonSubsequentReads()
    {
        var (channel, terminal) = CreateTerminal();
        await using var terminalCleanup = terminal;
        channel.Stdout.Push(TestMessageFactory.CreateChannelData(Enumerable.Repeat((byte)'a', 132 * 1024).ToArray()));
        channel.Stdout.Push(TestMessageFactory.CreateChannelData("AFTER"u8.ToArray()));

        await Assert.ThrowsAsync<SshException>(() => terminal.ExpectAsync("NEVER", CancellationToken.None));

        Assert.Equal("AFTER", await terminal.ExpectAsync("AFTER", CancellationToken.None));
    }

    [Fact]
    public async Task ExpectRegexMatchAsync_OverLimitFlood_DoesNotPoisonSubsequentReads()
    {
        var (channel, terminal) = CreateTerminal();
        await using var terminalCleanup = terminal;
        channel.Stdout.Push(TestMessageFactory.CreateChannelData(Enumerable.Repeat((byte)'a', 132 * 1024).ToArray()));
        channel.Stdout.Push(TestMessageFactory.CreateChannelData("AFTER"u8.ToArray()));

        await Assert.ThrowsAsync<SshException>(() => terminal.ExpectRegexMatchAsync("NEVER", CancellationToken.None));

        Assert.Equal("AFTER", await terminal.ExpectAsync("AFTER", CancellationToken.None));
    }

    [Theory]
    [InlineData("en#able")]
    [InlineData("bad>pass")]
    public async Task CiscoInitializeAndEnable_WrongPasswordWithPromptCharsEchoed_ThrowsRejectedEnable(string password)
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var device = new FakeDevice(channel) { EchoPassword = true };
        device.Greet();
        await using var terminal = new SshTerminal(channel);

        await Assert.ThrowsAsync<SshRejectedEnable>(() => terminal.CiscoInitializeAndEnable(password, Timeout()));

        Assert.False(device.Privileged);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task CiscoInitializeAndEnable_CorrectPasswordWithHashAcrossEchoModes_EntersPrivileged(bool echoPassword)
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var device = new FakeDevice(channel)
        {
            EnablePasswordValue = "en#able",
            EchoPassword = echoPassword,
            EchoCommands = true,
        };
        device.Greet();
        await using var terminal = new SshTerminal(channel);

        var cisco = await terminal.CiscoInitializeAndEnable("en#able", Timeout());

        Assert.True(device.Privileged);
        Assert.Equal(Surfus.Shell.Cisco.TerminalMode.Privileged, cisco.Mode);
        Assert.Equal("Router#", cisco.Prompt);
        Assert.Equal("Router", cisco.Name);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task CiscoInitializeAndEnable_PasswordMatchingPromptAcrossEchoModes_EntersPrivileged(bool echoPassword)
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var device = new FakeDevice(channel)
        {
            EnablePasswordValue = "Router#",
            EchoPassword = echoPassword,
            EchoCommands = true,
        };
        device.Greet();
        await using var terminal = new SshTerminal(channel);

        var cisco = await terminal.CiscoInitializeAndEnable("Router#", Timeout());

        Assert.True(device.Privileged);
        Assert.Equal(Surfus.Shell.Cisco.TerminalMode.Privileged, cisco.Mode);
        Assert.Equal("Router#", cisco.Prompt);
        Assert.Equal("Router", cisco.Name);
    }

    [Fact]
    public async Task CiscoInitializeAndEnable_NoPasswordPromptRefusal_ThrowsRejectedEnable()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var device = new FakeDevice(channel) { RefuseEnable = true };
        device.Greet();
        await using var terminal = new SshTerminal(channel);

        await Assert.ThrowsAsync<SshRejectedEnable>(() => terminal.CiscoInitializeAndEnable(EnablePassword, Timeout()));
    }

    private static CancellationToken Timeout(int seconds = 5) => new CancellationTokenSource(TimeSpan.FromSeconds(seconds)).Token;

    private static (SshChannel Channel, SshTerminal Terminal) CreateTerminal()
    {
        var channel = new SshChannel(0);
        return (channel, new SshTerminal(channel));
    }

    private sealed class FakeDevice
    {
        private readonly SshChannel _channel;
        private readonly StringBuilder _line = new();
        private bool _awaitingPassword;

        public FakeDevice(SshChannel channel)
        {
            _channel = channel;
            channel.Inbox.OnSend = OnSendAsync;
        }

        public string EnablePasswordValue { get; init; } = EnablePassword;
        public bool Privileged { get; private set; }
        public bool EchoPassword { get; init; } = true;
        public bool EchoCommands { get; init; } = true;
        public bool RefuseEnable { get; init; }
        public string? EnableBannerInsteadOfPassword { get; init; }
        public byte[]? FloodInsteadOfResponse { get; init; }
        public List<string> ReceivedLines { get; } = new();
        public TaskCompletionSource PasswordPromptSent { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public string Prompt => "Router" + (Privileged ? "#" : ">");

        public void Greet() => Write("\r\n" + Prompt);

        private Task OnSendAsync(IClientMessage message, CancellationToken cancellationToken)
        {
            if (message is not ChannelData data)
                return Task.CompletedTask;

            var text = Encoding.UTF8.GetString(data.Data.Span);
            lock (_line)
            {
                if (_awaitingPassword ? EchoPassword : EchoCommands)
                    Write(text);

                _line.Append(text);
                while (TryTakeLine(out var command))
                    Respond(command);
            }

            return Task.CompletedTask;
        }

        private bool TryTakeLine(out string command)
        {
            var current = _line.ToString();
            var index = current.IndexOf('\n');
            if (index < 0)
            {
                command = "";
                return false;
            }

            command = current.Substring(0, index).TrimEnd('\r').Trim();
            _line.Remove(0, index + 1);
            return true;
        }

        private void Respond(string command)
        {
            if (_awaitingPassword)
            {
                _awaitingPassword = false;
                if (FloodInsteadOfResponse != null)
                {
                    _channel.Stdout.Push(TestMessageFactory.CreateChannelData(FloodInsteadOfResponse, _channel.ClientId));
                    return;
                }

                if (command == EnablePasswordValue)
                {
                    Privileged = true;
                    Write("\r\n" + Prompt);
                }
                else
                {
                    Write("\r\n% Bad secrets\r\n\r\n" + Prompt);
                }
                return;
            }

            ReceivedLines.Add(command);
            if (command == "enable" && !Privileged && !RefuseEnable)
            {
                Write(EnableBannerInsteadOfPassword ?? "\r\nPassword: ");
                if (EnableBannerInsteadOfPassword == null)
                {
                    _awaitingPassword = true;
                    PasswordPromptSent.TrySetResult();
                }
            }
            else
            {
                Write("\r\n" + Prompt);
            }
        }

        private void Write(string text) =>
            _channel.Stdout.Push(TestMessageFactory.CreateChannelData(Encoding.UTF8.GetBytes(text), _channel.ClientId));
    }
}
