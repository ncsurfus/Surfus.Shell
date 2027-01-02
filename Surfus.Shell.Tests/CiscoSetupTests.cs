using System.Buffers.Binary;
using System.Text;
using Surfus.Shell.Cisco;
using Surfus.Shell.Exceptions;
using Surfus.Shell.Messages;
using Surfus.Shell.Messages.Channel;
using Surfus.Shell.Messages.Channel.Requests;

namespace Surfus.Shell.Tests;

public class CiscoSetupTests
{
    private const string EnablePassword = "enable";

    /// <summary>
    /// In-process Cisco CLI simulator driven through an open SshChannel without a network server.
    /// </summary>
    private sealed class FakeCiscoDevice
    {
        private readonly SshChannel _channel;
        private readonly object _gate = new();
        private readonly StringBuilder _line = new();
        private bool _awaitingPassword;
        private bool? _terminalEcho;

        public FakeCiscoDevice(SshChannel channel)
        {
            _channel = channel;
            channel.Inbox.OnSend = OnSendAsync;
        }

        public string Hostname { get; init; } = "Router";
        public bool Privileged { get; set; }
        public bool Echo { get; init; } = true;
        public bool AcceptLength0 { get; init; } = true;
        public bool AcceptPager0 { get; init; } = true;
        public string PasswordPrompt { get; init; } = "Password: ";
        public Func<string, Task?>? HoldResponse { get; set; }

        public List<string> Commands { get; } = new();
        public TaskCompletionSource InputReceived { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public string Prompt => Hostname + (Privileged ? "#" : ">");

        public void Greet() => Write("\r\n" + Prompt);

        private bool EchoEnabled => _terminalEcho ?? Echo;

        private Task OnSendAsync(IClientMessage message, CancellationToken cancellationToken)
        {
            if (message is ChannelRequestPseudoTerminal pty && TryGetEchoMode(pty.TerminalModes.Span, out var echo))
                _terminalEcho = echo;

            if (message is ChannelRequestPseudoTerminal or ChannelRequestShell)
            {
                _ = TestChannelFactory.DeliverChannelMessageAsync(_channel, MessageType.SSH_MSG_CHANNEL_SUCCESS);
                return Task.CompletedTask;
            }

            if (message is not ChannelData data)
                return Task.CompletedTask;

            var text = Encoding.UTF8.GetString(data.Data.Span);
            lock (_gate)
            {
                InputReceived.TrySetResult();
                if (EchoEnabled)
                    Write(text);
                _line.Append(text);
                while (TryTakeLine(out var command))
                    StartResponse(command);
            }

            return Task.CompletedTask;
        }

        private static bool TryGetEchoMode(ReadOnlySpan<byte> modes, out bool echo)
        {
            var index = 0;
            while (index < modes.Length)
            {
                var opcode = modes[index++];
                if (opcode == 0 || index + 4 > modes.Length)
                    break;

                var value = BinaryPrimitives.ReadUInt32BigEndian(modes.Slice(index, 4));
                index += 4;
                if (opcode == 53)
                {
                    echo = value != 0;
                    return true;
                }
            }

            echo = true;
            return false;
        }

        private bool TryTakeLine(out string command)
        {
            var text = _line.ToString();
            var index = text.IndexOf('\n');
            if (index < 0)
            {
                command = "";
                return false;
            }

            command = text.Substring(0, index).TrimEnd('\r').Trim();
            _line.Remove(0, index + 1);
            return true;
        }

        private void StartResponse(string command)
        {
            var hold = HoldResponse?.Invoke(command);
            if (hold == null)
            {
                Respond(command);
                return;
            }

            _ = hold.ContinueWith(
                _ =>
                {
                    lock (_gate)
                        Respond(command);
                },
                TaskScheduler.Default
            );
        }

        private void Respond(string command)
        {
            if (_awaitingPassword)
            {
                _awaitingPassword = false;

                if (command == EnablePassword)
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

            Commands.Add(command);

            switch (command)
            {
                case "enable" when !Privileged:
                    Write("\r\n" + PasswordPrompt);
                    _awaitingPassword = true;
                    break;
                case "ab cdef":
                    Write("\r\n% Unknown command: ab cdef\r\n" + Prompt);
                    break;
                case "":
                    Write("\r\n" + Prompt);
                    break;
                case "show version":
                    Write("\r\nCisco IOS Software, Test Version 15.1\r\n" + Prompt);
                    break;
                case "terminal length 0":
                    Write(AcceptLength0 ? "\r\n" + Prompt : "\r\n% Invalid input detected at '^' marker.\r\n" + Prompt);
                    break;
                case "terminal pager 0":
                    Write(AcceptPager0 ? "\r\n" + Prompt : "\r\n% Invalid input detected at '^' marker.\r\n" + Prompt);
                    break;
                default:
                    Write("\r\n% Unknown command: " + command + "\r\n" + Prompt);
                    break;
            }
        }

        private void Write(string text) =>
            _channel.Stdout.Push(TestMessageFactory.CreateChannelData(Encoding.UTF8.GetBytes(text), _channel.ClientId));
    }

    private static CancellationToken Timeout(int seconds = 2) => new CancellationTokenSource(TimeSpan.FromSeconds(seconds)).Token;

    [Fact]
    public async Task FixTerminalLength_DeviceDoesNotEcho_WaitsForPromptAndConsumesOutput()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var device = new FakeCiscoDevice(channel) { Echo = false, Privileged = true };
        await using var terminal = new SshTerminal(channel);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(2));

        await terminal.FixTerminalLength("Router#", cts.Token);

        Assert.Equal(new[] { "terminal length 0", "terminal pager 0" }, device.Commands);

        await terminal.WriteLineAsync("show version", cts.Token);
        var output = await terminal.ExpectAsync("Router#", cts.Token);
        Assert.Contains("Test Version", output);
    }

    [Fact]
    public async Task FixTerminalLength_WaitsForPromptAfterCommandEcho()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var device = new FakeCiscoDevice(channel) { Privileged = true };
        var responseGate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var lengthEchoed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        device.HoldResponse = command =>
        {
            if (command != "terminal length 0")
                return null;
            lengthEchoed.TrySetResult();
            return responseGate.Task;
        };

        await using var terminal = new SshTerminal(channel);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));

        var fix = terminal.FixTerminalLength("Router#", cts.Token);
        await lengthEchoed.Task.WaitAsync(TimeSpan.FromSeconds(2));
        await Task.Delay(100);

        Assert.False(fix.IsCompleted);
        Assert.DoesNotContain("terminal pager 0", device.Commands);

        responseGate.SetResult();
        await fix;

        Assert.Equal(new[] { "terminal length 0", "terminal pager 0" }, device.Commands);
    }

    [Theory]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public async Task FixTerminalLength_RejectedPagerCommand_ConsumesErrorAndReachesPrompt(bool acceptLength0, bool acceptPager0)
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var device = new FakeCiscoDevice(channel)
        {
            Privileged = true,
            AcceptLength0 = acceptLength0,
            AcceptPager0 = acceptPager0,
        };
        await using var terminal = new SshTerminal(channel);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(2));

        await terminal.FixTerminalLength("Router#", cts.Token);

        await terminal.WriteLineAsync("show version", cts.Token);
        var output = await terminal.ExpectAsync("Router#", cts.Token);
        Assert.Contains("Test Version", output);
        Assert.DoesNotContain("Invalid input", output);
        Assert.Equal(new[] { "terminal length 0", "terminal pager 0", "show version" }, device.Commands);
    }

    [Theory]
    [InlineData("Password: ")]
    [InlineData("password: ")]
    [InlineData("Password:")]
    [InlineData("PASSWORD: ")]
    public async Task CiscoInitializeAndEnable_EnablePasswordPromptVariants_EntersPrivilegedMode(string passwordPrompt)
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var device = new FakeCiscoDevice(channel) { PasswordPrompt = passwordPrompt };
        device.Greet();
        await using var terminal = new SshTerminal(channel);

        var cisco = await terminal.CiscoInitializeAndEnable(EnablePassword, Timeout());

        Assert.Equal("Router", cisco.Name);
        Assert.Equal("Router#", cisco.Prompt);
        Assert.Equal(Surfus.Shell.Cisco.TerminalMode.Privileged, cisco.Mode);
    }

    [Fact]
    public async Task CiscoInitializeAndEnable_AlreadyPrivileged_PromptVariantWithPunctuation()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var device = new FakeCiscoDevice(channel) { Hostname = "core-sw.1", Privileged = true };
        device.Greet();
        await using var terminal = new SshTerminal(channel);

        var cisco = await terminal.CiscoInitializeAndEnable(EnablePassword, Timeout());

        Assert.Equal("core-sw.1", cisco.Name);
        Assert.Equal("core-sw.1#", cisco.Prompt);
        Assert.Equal(Surfus.Shell.Cisco.TerminalMode.Privileged, cisco.Mode);
    }

    [Fact]
    public async Task CiscoInitializeAndEnable_CancellationDuringPromptDetection_ThrowsOperationCanceledException()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var device = new FakeCiscoDevice(channel) { Privileged = true };
        var neverRespond = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        device.HoldResponse = _ => neverRespond.Task;
        device.Greet();
        await using var terminal = new SshTerminal(channel);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));

        var init = terminal.CiscoInitializeAndEnable(EnablePassword, cts.Token);
        await device.InputReceived.Task.WaitAsync(TimeSpan.FromSeconds(2));
        cts.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => init.WaitAsync(TimeSpan.FromSeconds(5)));
    }

    [Fact]
    public async Task CiscoInitializeAndEnable_CancellationDuringPromptValidation_ThrowsOperationCanceledException()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var device = new FakeCiscoDevice(channel) { Privileged = true };
        device.Greet();
        var validationSeen = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var neverRespond = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        device.HoldResponse = command =>
        {
            if (command != "a bcdef")
                return null;
            validationSeen.TrySetResult();
            return neverRespond.Task;
        };

        await using var terminal = new SshTerminal(channel);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));

        var init = terminal.CiscoInitializeAndEnable(EnablePassword, cts.Token);
        await validationSeen.Task.WaitAsync(TimeSpan.FromSeconds(2));
        cts.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => init.WaitAsync(TimeSpan.FromSeconds(5)));
    }

    [Fact]
    public async Task CiscoInitializeAndEnable_DiscoversPromptWithTerminalEchoDisabled()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var device = new FakeCiscoDevice(channel);
        await using var terminal = new SshTerminal(channel, new TerminalOptions { Echo = false });
        await terminal.RequestAsync(Timeout());
        device.Greet();

        var cisco = await terminal.CiscoInitializeAndEnable(EnablePassword, Timeout());

        Assert.True(device.Privileged);
        Assert.Equal("Router", cisco.Name);
        Assert.Equal("Router#", cisco.Prompt);
        Assert.Equal(Surfus.Shell.Cisco.TerminalMode.Privileged, cisco.Mode);
    }

    [Fact]
    public async Task CiscoInitializeAndEnable_EmptyInitialRead_ThrowsBeforeProbing()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var device = new FakeCiscoDevice(channel) { Privileged = true };
        channel.Stdout.Complete();
        await using var terminal = new SshTerminal(channel);

        var error = await Assert.ThrowsAsync<SshException>(() =>
            terminal.CiscoInitializeAndEnable(EnablePassword, Timeout()).WaitAsync(TimeSpan.FromSeconds(5))
        );

        Assert.Contains("closed", error.Message, StringComparison.OrdinalIgnoreCase);
        Assert.False(device.InputReceived.Task.IsCompleted);
    }
}
