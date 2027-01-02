using System.Text.Json;
using System.Xml.Linq;
using Surfus.Shell.Network;
using Surfus.Shell.Network.Exceptions;

namespace Surfus.Shell.Tests;

public class NetworkDeviceSessionTests
{
    private static CancellationToken Timeout(int seconds = 5) => new CancellationTokenSource(TimeSpan.FromSeconds(seconds)).Token;

    [Fact]
    public async Task AristaEos_Initialize_EntersPrivilegedModeAndDisablesPaging()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var device = new FakeNetworkDevice(channel, FakeNetworkVendor.AristaEos) { Hostname = "leaf-1" };
        device.Greet();
        await using var terminal = new SshTerminal(channel);

        var session = await NetworkDeviceSession.InitializeAsync(
            terminal,
            new AristaEosProfile(),
            new NetworkDeviceOptions { EnablePassword = "enable" },
            Timeout()
        );

        Assert.Equal(NetworkDeviceMode.Privileged, session.Mode);
        Assert.Equal("leaf-1", session.Hostname);
        Assert.Equal("leaf-1#", session.Prompt.Text);
        Assert.Equal(new[] { "enable", "terminal length 0" }, device.ReceivedCommands);
        Assert.Equal(1, device.PasswordAttempts);
    }

    [Fact]
    public async Task AristaEos_Initialize_AlreadyPrivileged_SkipsEnable()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var device = new FakeNetworkDevice(channel, FakeNetworkVendor.AristaEos) { Hostname = "leaf-1", Privileged = true };
        device.Greet();
        await using var terminal = new SshTerminal(channel);

        var session = await NetworkDeviceSession.InitializeAsync(terminal, new AristaEosProfile(), cancellationToken: Timeout());

        Assert.Equal(NetworkDeviceMode.Privileged, session.Mode);
        Assert.Equal(new[] { "terminal length 0" }, device.ReceivedCommands);
        Assert.Equal(0, device.PasswordAttempts);
    }

    [Fact]
    public async Task AristaEos_Initialize_EnableWithoutPassword_SucceedsWhenDeviceDoesNotAsk()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var device = new FakeNetworkDevice(channel, FakeNetworkVendor.AristaEos) { Hostname = "leaf-1", RequiresEnablePassword = false };
        device.Greet();
        await using var terminal = new SshTerminal(channel);

        var session = await NetworkDeviceSession.InitializeAsync(terminal, new AristaEosProfile(), cancellationToken: Timeout());

        Assert.Equal(NetworkDeviceMode.Privileged, session.Mode);
        Assert.Equal(new[] { "enable", "terminal length 0" }, device.ReceivedCommands);
        Assert.Equal(0, device.PasswordAttempts);
    }

    [Fact]
    public async Task AristaEos_Initialize_MissingEnablePassword_ThrowsRejectedEnable()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var device = new FakeNetworkDevice(channel, FakeNetworkVendor.AristaEos) { Hostname = "leaf-1" };
        device.Greet();
        await using var terminal = new SshTerminal(channel);

        await Assert.ThrowsAsync<NetworkEnableRejectedException>(() =>
            NetworkDeviceSession.InitializeAsync(terminal, new AristaEosProfile(), cancellationToken: Timeout())
        );

        Assert.False(device.Privileged);
        Assert.Equal(new[] { "enable" }, device.ReceivedCommands);
        Assert.Equal(0, device.PasswordAttempts);
    }

    [Fact]
    public async Task AristaEos_Initialize_EchoedPasswordEndingInPromptCharacter_IsIgnored()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var device = new FakeNetworkDevice(channel, FakeNetworkVendor.AristaEos)
        {
            Hostname = "leaf-1",
            EnablePassword = "secret#",
            EchoPasswords = true,
        };
        device.Greet();
        await using var terminal = new SshTerminal(channel);

        var session = await NetworkDeviceSession.InitializeAsync(
            terminal,
            new AristaEosProfile(),
            new NetworkDeviceOptions { EnablePassword = "secret#", SuppressPaging = false },
            Timeout()
        );

        Assert.Equal(NetworkDeviceMode.Privileged, session.Mode);
        Assert.Equal("leaf-1#", session.Prompt.Text);
    }

    [Theory]
    [InlineData("secret#", false)]
    [InlineData("leaf-1#extra", false)]
    [InlineData("secret#", true)]
    [InlineData("leaf-1#extra", true)]
    public async Task AristaEos_Initialize_ChunkedEchoedPassword_IsIgnored(string password, bool crlfEcho)
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var device = new FakeNetworkDevice(channel, FakeNetworkVendor.AristaEos)
        {
            Hostname = "leaf-1",
            EnablePassword = password,
            EchoPasswords = true,
            EchoPasswordsWithCrlf = crlfEcho,
            ChunkSize = 1,
        };
        device.Greet();
        await using var terminal = new SshTerminal(channel);

        var session = await NetworkDeviceSession.InitializeAsync(
            terminal,
            new AristaEosProfile(),
            new NetworkDeviceOptions { EnablePassword = password, SuppressPaging = false },
            Timeout(10)
        );

        Assert.Equal(NetworkDeviceMode.Privileged, session.Mode);
        Assert.Equal("leaf-1#", session.Prompt.Text);
    }

    [Fact]
    public async Task AristaEos_Initialize_EchoedPasswordAfterSplitPromptWhitespace_IsIgnored()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var device = new FakeNetworkDevice(channel, FakeNetworkVendor.AristaEos)
        {
            Hostname = "leaf-1",
            EnablePassword = "secret#",
            EchoPasswords = true,
            ChunkSize = 11,
            EchoChunkSize = 1,
        };
        device.Greet();
        await using var terminal = new SshTerminal(channel);

        var session = await NetworkDeviceSession.InitializeAsync(
            terminal,
            new AristaEosProfile(),
            new NetworkDeviceOptions { EnablePassword = "secret#", SuppressPaging = false },
            Timeout(10)
        );

        Assert.Equal(NetworkDeviceMode.Privileged, session.Mode);
        Assert.Equal("leaf-1#", session.Prompt.Text);
    }

    [Fact]
    public async Task AristaEos_Initialize_PasswordMatchingPromptText_WithEchoDisabled_Succeeds()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var device = new FakeNetworkDevice(channel, FakeNetworkVendor.AristaEos)
        {
            Hostname = "leaf-1",
            EnablePassword = "leaf-1#",
            EchoPasswords = false,
        };
        device.Greet();
        await using var terminal = new SshTerminal(channel);

        var session = await NetworkDeviceSession.InitializeAsync(
            terminal,
            new AristaEosProfile(),
            new NetworkDeviceOptions { EnablePassword = "leaf-1#", SuppressPaging = false },
            Timeout()
        );

        Assert.Equal(NetworkDeviceMode.Privileged, session.Mode);
        Assert.Equal("leaf-1#", session.Prompt.Text);
    }

    [Fact]
    public async Task AristaEos_Initialize_EnablePasswordWithNewline_ThrowsBeforeSendingCommands()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var device = new FakeNetworkDevice(channel, FakeNetworkVendor.AristaEos) { Hostname = "leaf-1" };
        device.Greet();
        await using var terminal = new SshTerminal(channel);

        await Assert.ThrowsAsync<ArgumentException>(() =>
            NetworkDeviceSession.InitializeAsync(
                terminal,
                new AristaEosProfile(),
                new NetworkDeviceOptions { EnablePassword = "enable\nreload" },
                Timeout()
            )
        );

        Assert.Empty(device.ReceivedCommands);
    }

    [Fact]
    public async Task AristaEos_Initialize_EnableRefused_ThrowsRejectedEnableWithoutPaging()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var device = new FakeNetworkDevice(channel, FakeNetworkVendor.AristaEos) { Hostname = "leaf-1", RefuseEnable = true };
        device.Greet();
        await using var terminal = new SshTerminal(channel);

        await Assert.ThrowsAsync<NetworkEnableRejectedException>(() =>
            NetworkDeviceSession.InitializeAsync(terminal, new AristaEosProfile(), cancellationToken: Timeout())
        );

        Assert.False(device.Privileged);
        Assert.Equal(new[] { "enable" }, device.ReceivedCommands);
    }

    [Fact]
    public async Task AristaEos_Initialize_StartingInConfigurationMode_ThrowsNetworkDeviceException()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var device = new FakeNetworkDevice(channel, FakeNetworkVendor.AristaEos)
        {
            Hostname = "leaf-1",
            Privileged = true,
            Configuration = true,
        };
        device.Greet();
        await using var terminal = new SshTerminal(channel);

        await Assert.ThrowsAsync<NetworkDeviceException>(() =>
            NetworkDeviceSession.InitializeAsync(
                terminal,
                new AristaEosProfile(),
                new NetworkDeviceOptions { SuppressPaging = false },
                Timeout()
            )
        );

        Assert.Empty(device.ReceivedCommands);
    }

    [Fact]
    public async Task AristaEos_Initialize_WrongEnablePassword_ThrowsRejectedEnable()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var device = new FakeNetworkDevice(channel, FakeNetworkVendor.AristaEos) { Hostname = "leaf-1" };
        device.Greet();
        await using var terminal = new SshTerminal(channel);

        await Assert.ThrowsAsync<NetworkEnableRejectedException>(() =>
            NetworkDeviceSession.InitializeAsync(
                terminal,
                new AristaEosProfile(),
                new NetworkDeviceOptions { EnablePassword = "wrong" },
                Timeout()
            )
        );

        Assert.False(device.Privileged);
        Assert.Equal(new[] { "enable" }, device.ReceivedCommands);
        Assert.Equal(1, device.PasswordAttempts);
    }

    [Fact]
    public async Task AristaEos_Initialize_EchoedPasswordEndingLikePrompt_DoesNotMisleadEnableWait()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var releasePasswordResponse = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var passwordReceived = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var device = new FakeNetworkDevice(channel, FakeNetworkVendor.AristaEos)
        {
            Hostname = "leaf-1",
            EnablePassword = "secret#",
            EchoPasswords = true,
            HoldResponse = command =>
            {
                if (command != "secret#")
                    return null;

                passwordReceived.TrySetResult();
                return releasePasswordResponse.Task;
            },
        };
        device.Greet();
        await using var terminal = new SshTerminal(channel);

        var init = NetworkDeviceSession.InitializeAsync(
            terminal,
            new AristaEosProfile(),
            new NetworkDeviceOptions { EnablePassword = "secret#" },
            Timeout()
        );
        await passwordReceived.Task.WaitAsync(TimeSpan.FromSeconds(2));
        await Task.Delay(50);

        Assert.False(init.IsCompleted);

        releasePasswordResponse.SetResult();
        var session = await init;
        Assert.Equal(NetworkDeviceMode.Privileged, session.Mode);
        Assert.True(device.Privileged);
    }

    [Fact]
    public async Task AristaEos_Initialize_RejectedPagingCommand_StillInitializes()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var device = new FakeNetworkDevice(channel, FakeNetworkVendor.AristaEos)
        {
            Hostname = "leaf-1",
            Privileged = true,
            RejectPaging = true,
        };
        device.Greet();
        await using var terminal = new SshTerminal(channel);

        var session = await NetworkDeviceSession.InitializeAsync(terminal, new AristaEosProfile(), cancellationToken: Timeout());

        Assert.Equal(NetworkDeviceMode.Privileged, session.Mode);
        Assert.Equal(new[] { "terminal length 0" }, device.ReceivedCommands);
    }

    [Fact]
    public async Task AristaEos_Initialize_SuppressPagingDisabled_SkipsPagingCommands()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var device = new FakeNetworkDevice(channel, FakeNetworkVendor.AristaEos) { Hostname = "leaf-1", Privileged = true };
        device.Greet();
        await using var terminal = new SshTerminal(channel);

        await NetworkDeviceSession.InitializeAsync(
            terminal,
            new AristaEosProfile(),
            new NetworkDeviceOptions { SuppressPaging = false },
            Timeout()
        );

        Assert.Empty(device.ReceivedCommands);
    }

    [Fact]
    public async Task AristaEos_RunCommand_ReturnsOutputWithoutEchoOrPrompt()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var device = new FakeNetworkDevice(channel, FakeNetworkVendor.AristaEos) { Hostname = "leaf-1", Privileged = true };
        device.Responses["show version"] = "Arista EOS 4.30";
        device.Greet();
        await using var terminal = new SshTerminal(channel);
        var session = await NetworkDeviceSession.InitializeAsync(
            terminal,
            new AristaEosProfile(),
            new NetworkDeviceOptions { SuppressPaging = false },
            Timeout()
        );

        var result = await session.RunCommandAsync("show version", Timeout());

        Assert.Equal("show version", result.Command);
        Assert.Equal("Arista EOS 4.30", result.Output);
        Assert.False(result.IsError);
        Assert.Null(result.Error);
    }

    [Fact]
    public async Task AristaEos_RunCommand_CommandWithSurroundingWhitespace_StripsEcho()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var device = new FakeNetworkDevice(channel, FakeNetworkVendor.AristaEos) { Hostname = "leaf-1", Privileged = true };
        device.Responses["show version"] = "Arista EOS 4.30";
        device.Greet();
        await using var terminal = new SshTerminal(channel);
        var session = await NetworkDeviceSession.InitializeAsync(
            terminal,
            new AristaEosProfile(),
            new NetworkDeviceOptions { SuppressPaging = false },
            Timeout()
        );

        var result = await session.RunCommandAsync(" show version ", Timeout());

        Assert.Equal("Arista EOS 4.30", result.Output);
        Assert.False(result.IsError);
    }

    [Fact]
    public async Task AristaEos_RunCommand_DetectsErrorOutput()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var device = new FakeNetworkDevice(channel, FakeNetworkVendor.AristaEos) { Hostname = "leaf-1", Privileged = true };
        device.Responses["show bad"] = "% Invalid input (at token 0: 'bad')";
        device.Greet();
        await using var terminal = new SshTerminal(channel);
        var session = await NetworkDeviceSession.InitializeAsync(
            terminal,
            new AristaEosProfile(),
            new NetworkDeviceOptions { SuppressPaging = false },
            Timeout()
        );

        var result = await session.RunCommandAsync("show bad", Timeout());

        Assert.True(result.IsError);
        Assert.Equal("% Invalid input (at token 0: 'bad')", result.Error);
        Assert.Contains("Invalid input", result.Output);
    }

    [Fact]
    public async Task AristaEos_RunCommand_EchoDisabled_ReturnsOnlyDeviceOutput()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var device = new FakeNetworkDevice(channel, FakeNetworkVendor.AristaEos)
        {
            Hostname = "leaf-1",
            Privileged = true,
            EchoCommands = false,
        };
        device.Responses["show version"] = "Arista EOS 4.30";
        device.Greet();
        await using var terminal = new SshTerminal(channel);
        var session = await NetworkDeviceSession.InitializeAsync(
            terminal,
            new AristaEosProfile(),
            new NetworkDeviceOptions { SuppressPaging = false },
            Timeout()
        );

        var result = await session.RunCommandAsync("show version", Timeout());

        Assert.Equal("Arista EOS 4.30", result.Output);
        Assert.False(result.IsError);
    }

    [Fact]
    public async Task AristaEos_RunCommand_DoesNotTreatEchoedCommandTextAsCommandError()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var device = new FakeNetworkDevice(channel, FakeNetworkVendor.AristaEos) { Hostname = "leaf-1", Privileged = true };
        device.Responses["show % Invalid"] = "ok";
        device.Greet();
        await using var terminal = new SshTerminal(channel);
        var session = await NetworkDeviceSession.InitializeAsync(
            terminal,
            new AristaEosProfile(),
            new NetworkDeviceOptions { SuppressPaging = false },
            Timeout()
        );

        var result = await session.RunCommandAsync("show % Invalid", Timeout());

        Assert.Equal("ok", result.Output);
        Assert.False(result.IsError);
    }

    [Fact]
    public async Task AristaEos_ConfigurationMode_EntersSubmodeAndExits()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var device = new FakeNetworkDevice(channel, FakeNetworkVendor.AristaEos) { Hostname = "leaf-1", Privileged = true };
        device.Greet();
        await using var terminal = new SshTerminal(channel);
        var session = await NetworkDeviceSession.InitializeAsync(
            terminal,
            new AristaEosProfile(),
            new NetworkDeviceOptions { SuppressPaging = false },
            Timeout()
        );

        var configPrompt = await session.EnterConfigurationModeAsync(Timeout());
        Assert.Equal(NetworkDeviceMode.Configuration, configPrompt.Mode);
        Assert.Equal("leaf-1(config)#", configPrompt.Text);

        var submodeResult = await session.RunCommandAsync("interface Ethernet1", Timeout());
        Assert.Equal("", submodeResult.Output);
        Assert.Equal(NetworkDeviceMode.Configuration, session.Mode);
        Assert.Equal("leaf-1(config-if)#", session.Prompt.Text);

        var privilegedPrompt = await session.ExitConfigurationModeAsync(Timeout());
        Assert.Equal(NetworkDeviceMode.Privileged, privilegedPrompt.Mode);
        Assert.Equal("leaf-1#", privilegedPrompt.Text);
        Assert.Equal(new[] { "configure terminal", "interface Ethernet1", "end" }, device.ReceivedCommands);
    }

    [Fact]
    public async Task AristaEos_RunCommand_PromptChangeUpdatesModeAndPrompt()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var device = new FakeNetworkDevice(channel, FakeNetworkVendor.AristaEos) { Hostname = "leaf-1", Privileged = true };
        device.Greet();
        await using var terminal = new SshTerminal(channel);
        var session = await NetworkDeviceSession.InitializeAsync(
            terminal,
            new AristaEosProfile(),
            new NetworkDeviceOptions { SuppressPaging = false },
            Timeout()
        );

        await session.RunCommandAsync("configure terminal", Timeout());

        Assert.Equal(NetworkDeviceMode.Configuration, session.Mode);
        Assert.Equal("leaf-1(config)#", session.Prompt.Text);

        await session.RunCommandAsync("end", Timeout());

        Assert.Equal(NetworkDeviceMode.Privileged, session.Mode);
        Assert.Equal("leaf-1#", session.Prompt.Text);
    }

    [Fact]
    public async Task AristaEos_EnterConfigurationMode_Rejected_ThrowsAndKeepsPreviousMode()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var device = new FakeNetworkDevice(channel, FakeNetworkVendor.AristaEos) { Hostname = "leaf-1", Privileged = true };
        device.Responses["configure terminal"] = "% Invalid input";
        device.Greet();
        await using var terminal = new SshTerminal(channel);
        var session = await NetworkDeviceSession.InitializeAsync(
            terminal,
            new AristaEosProfile(),
            new NetworkDeviceOptions { SuppressPaging = false },
            Timeout()
        );

        await Assert.ThrowsAsync<NetworkDeviceException>(() => session.EnterConfigurationModeAsync(Timeout()));

        Assert.Equal(NetworkDeviceMode.Privileged, session.Mode);
        Assert.Equal("leaf-1#", session.Prompt.Text);
    }

    [Fact]
    public async Task AristaEos_ConfigurationModeMethods_ValidateCurrentState()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var device = new FakeNetworkDevice(channel, FakeNetworkVendor.AristaEos) { Hostname = "leaf-1", Privileged = true };
        device.Greet();
        await using var terminal = new SshTerminal(channel);
        var session = await NetworkDeviceSession.InitializeAsync(
            terminal,
            new AristaEosProfile(),
            new NetworkDeviceOptions { SuppressPaging = false },
            Timeout()
        );

        await Assert.ThrowsAsync<InvalidOperationException>(() => session.ExitConfigurationModeAsync(Timeout()));
        await session.EnterConfigurationModeAsync(Timeout());
        await Assert.ThrowsAsync<InvalidOperationException>(() => session.EnterConfigurationModeAsync(Timeout()));
        await session.ExitConfigurationModeAsync(Timeout());
        await Assert.ThrowsAsync<InvalidOperationException>(() => session.ExitConfigurationModeAsync(Timeout()));
        Assert.Equal(new[] { "configure terminal", "end" }, device.ReceivedCommands);
    }

    [Fact]
    public async Task AristaEos_RunCommand_PromptLikeLineInOutput_DoesNotEndCommandEarly()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var device = new FakeNetworkDevice(channel, FakeNetworkVendor.AristaEos) { Hostname = "leaf-1", Privileged = true };
        device.Responses["show run"] = "banner\r\nleaf-1#\r\nmore";
        device.Responses["show version"] = "Arista EOS 4.30";
        device.Greet();
        await using var terminal = new SshTerminal(channel);
        var session = await NetworkDeviceSession.InitializeAsync(
            terminal,
            new AristaEosProfile(),
            new NetworkDeviceOptions { SuppressPaging = false },
            Timeout()
        );

        var first = await session.RunCommandAsync("show run", Timeout());
        var second = await session.RunCommandAsync("show version", Timeout());

        Assert.Equal("banner\r\nleaf-1#\r\nmore", first.Output);
        Assert.False(first.IsError);
        Assert.Equal("Arista EOS 4.30", second.Output);
        Assert.Equal("leaf-1#", session.Prompt.Text);
    }

    [Fact]
    public async Task AristaEos_RunCommand_ChunkedOutputAndPrompt_CompletesWithFullOutput()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var device = new FakeNetworkDevice(channel, FakeNetworkVendor.AristaEos)
        {
            Hostname = "leaf-1",
            Privileged = true,
            ChunkSize = 1,
        };
        device.Responses["show version"] = "Arista EOS 4.30";
        device.Greet();
        await using var terminal = new SshTerminal(channel);
        var session = await NetworkDeviceSession.InitializeAsync(
            terminal,
            new AristaEosProfile(),
            new NetworkDeviceOptions { SuppressPaging = false },
            Timeout()
        );

        var result = await session.RunCommandAsync("show version", Timeout());

        Assert.Equal("Arista EOS 4.30", result.Output);
        Assert.Equal("leaf-1#", session.Prompt.Text);
    }

    [Fact]
    public async Task AristaEos_RunCommand_CancellationInFlight_MarksSessionFaulted()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var commandStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var neverRespond = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var device = new FakeNetworkDevice(channel, FakeNetworkVendor.AristaEos)
        {
            Hostname = "leaf-1",
            Privileged = true,
            HoldResponse = command =>
            {
                if (command != "show slow")
                    return null;

                commandStarted.TrySetResult();
                return neverRespond.Task;
            },
        };
        device.Greet();
        await using var terminal = new SshTerminal(channel);
        var session = await NetworkDeviceSession.InitializeAsync(
            terminal,
            new AristaEosProfile(),
            new NetworkDeviceOptions { SuppressPaging = false },
            Timeout()
        );
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));

        var run = session.RunCommandAsync("show slow", cts.Token);
        await commandStarted.Task.WaitAsync(TimeSpan.FromSeconds(2));
        cts.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => run);
        await Assert.ThrowsAsync<NetworkDeviceException>(() => session.RunCommandAsync("show version", Timeout()));
        Assert.DoesNotContain("show version", device.ReceivedCommands);
    }

    [Fact]
    public async Task AristaEos_RunCommand_ConcurrentCalls_AreSerialized()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var firstStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseFirst = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var sent = new List<string>();
        var device = new FakeNetworkDevice(channel, FakeNetworkVendor.AristaEos)
        {
            Hostname = "leaf-1",
            Privileged = true,
            HoldResponse = command =>
            {
                lock (sent)
                    sent.Add(command);
                if (command != "first")
                    return null;

                firstStarted.TrySetResult();
                return releaseFirst.Task;
            },
        };
        device.Responses["first"] = "one";
        device.Responses["second"] = "two";
        device.Greet();
        await using var terminal = new SshTerminal(channel);
        var session = await NetworkDeviceSession.InitializeAsync(
            terminal,
            new AristaEosProfile(),
            new NetworkDeviceOptions { SuppressPaging = false },
            Timeout()
        );

        var first = session.RunCommandAsync("first", Timeout());
        await firstStarted.Task.WaitAsync(TimeSpan.FromSeconds(2));
        var second = session.RunCommandAsync("second", Timeout());
        await Task.Delay(50);

        Assert.False(second.IsCompleted);
        lock (sent)
            Assert.Equal(new[] { "first" }, sent);

        releaseFirst.SetResult();
        var results = await Task.WhenAll(first, second);

        Assert.Equal("one", results[0].Output);
        Assert.Equal("two", results[1].Output);
    }

    [Fact]
    public async Task AristaEos_RunCommand_LargeOutput_StillCompletes()
    {
        var output = new string('a', 64 * 1024);
        var channel = await TestChannelFactory.OpenChannelAsync();
        var device = new FakeNetworkDevice(channel, FakeNetworkVendor.AristaEos) { Hostname = "leaf-1", Privileged = true };
        device.Responses["show big"] = output;
        device.Greet();
        await using var terminal = new SshTerminal(channel);
        var session = await NetworkDeviceSession.InitializeAsync(
            terminal,
            new AristaEosProfile(),
            new NetworkDeviceOptions { SuppressPaging = false },
            Timeout()
        );

        var result = await session.RunCommandAsync("show big", Timeout(10));

        Assert.Equal(output, result.Output);
        Assert.False(result.IsError);
    }

    [Fact]
    public async Task AristaEos_EnterPrivilegedMode_ReenablesDisabledSession()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var device = new FakeNetworkDevice(channel, FakeNetworkVendor.AristaEos) { Hostname = "leaf-1", Privileged = true };
        device.Greet();
        await using var terminal = new SshTerminal(channel);
        var session = await NetworkDeviceSession.InitializeAsync(
            terminal,
            new AristaEosProfile(),
            new NetworkDeviceOptions { SuppressPaging = false },
            Timeout()
        );

        await session.RunCommandAsync("disable", Timeout());
        Assert.Equal(NetworkDeviceMode.User, session.Mode);

        var prompt = await session.EnterPrivilegedModeAsync("enable", Timeout());

        Assert.Equal(NetworkDeviceMode.Privileged, prompt.Mode);
        Assert.Equal("leaf-1#", prompt.Text);
    }

    [Fact]
    public async Task AristaEos_EnterPrivilegedMode_WrongPasswordRejection_AllowsRetry()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var device = new FakeNetworkDevice(channel, FakeNetworkVendor.AristaEos) { Hostname = "leaf-1", Privileged = true };
        device.Greet();
        await using var terminal = new SshTerminal(channel);
        var session = await NetworkDeviceSession.InitializeAsync(
            terminal,
            new AristaEosProfile(),
            new NetworkDeviceOptions { SuppressPaging = false },
            Timeout()
        );

        await session.RunCommandAsync("disable", Timeout());
        await Assert.ThrowsAsync<NetworkEnableRejectedException>(() => session.EnterPrivilegedModeAsync("wrong", Timeout()));

        Assert.Equal(NetworkDeviceMode.User, session.Mode);

        var prompt = await session.EnterPrivilegedModeAsync("enable", Timeout());

        Assert.Equal(NetworkDeviceMode.Privileged, prompt.Mode);
        Assert.Equal("leaf-1#", prompt.Text);
    }

    [Fact]
    public async Task Junos_Initialize_NoEnableAndDisablesPaging()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var device = new FakeNetworkDevice(channel, FakeNetworkVendor.JuniperJunos) { Hostname = "router-1", Username = "admin" };
        device.Greet();
        await using var terminal = new SshTerminal(channel);

        var session = await NetworkDeviceSession.InitializeAsync(
            terminal,
            new JuniperJunosProfile(),
            new NetworkDeviceOptions { EnablePassword = "unused" },
            Timeout()
        );

        Assert.Equal(NetworkDeviceMode.Privileged, session.Mode);
        Assert.Equal("router-1", session.Hostname);
        Assert.Equal("admin@router-1>", session.Prompt.Text);
        Assert.Equal(new[] { "set cli screen-length 0" }, device.ReceivedCommands);
        Assert.Equal(0, device.PasswordAttempts);
    }

    [Fact]
    public async Task Junos_EnterPrivilegedMode_ThrowsWhenProfileHasNoEnableProcedure()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var device = new FakeNetworkDevice(channel, FakeNetworkVendor.JuniperJunos) { Hostname = "router-1" };
        device.Greet();
        await using var terminal = new SshTerminal(channel);
        var session = await NetworkDeviceSession.InitializeAsync(
            terminal,
            new JuniperJunosProfile(),
            new NetworkDeviceOptions { SuppressPaging = false },
            Timeout()
        );

        await Assert.ThrowsAsync<InvalidOperationException>(() => session.EnterPrivilegedModeAsync(cancellationToken: Timeout()));
    }

    [Fact]
    public async Task Junos_Initialize_RejectedPagingCommand_StillInitializes()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var device = new FakeNetworkDevice(channel, FakeNetworkVendor.JuniperJunos) { Hostname = "router-1", RejectPaging = true };
        device.Greet();
        await using var terminal = new SshTerminal(channel);

        var session = await NetworkDeviceSession.InitializeAsync(terminal, new JuniperJunosProfile(), cancellationToken: Timeout());

        Assert.Equal(NetworkDeviceMode.Privileged, session.Mode);
        Assert.Equal(new[] { "set cli screen-length 0" }, device.ReceivedCommands);
    }

    [Fact]
    public async Task Junos_ConfigurationMode_RoundTripHandlesEditBanner()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var device = new FakeNetworkDevice(channel, FakeNetworkVendor.JuniperJunos) { Hostname = "router-1", Username = "admin" };
        device.Greet();
        await using var terminal = new SshTerminal(channel);
        var session = await NetworkDeviceSession.InitializeAsync(
            terminal,
            new JuniperJunosProfile(),
            new NetworkDeviceOptions { SuppressPaging = false },
            Timeout()
        );

        var configPrompt = await session.EnterConfigurationModeAsync(Timeout());
        Assert.Equal(NetworkDeviceMode.Configuration, configPrompt.Mode);
        Assert.Equal("admin@router-1#", configPrompt.Text);

        var setResult = await session.RunCommandAsync("set system host-name edge-1", Timeout());
        Assert.Equal("", setResult.Output);

        var operationalPrompt = await session.ExitConfigurationModeAsync(Timeout());
        Assert.Equal(NetworkDeviceMode.Privileged, operationalPrompt.Mode);
        Assert.Equal("admin@router-1>", operationalPrompt.Text);
        Assert.Equal(new[] { "configure", "set system host-name edge-1", "exit configuration-mode" }, device.ReceivedCommands);
    }

    [Fact]
    public async Task Junos_ErrorPatterns_DetectSyntaxErrorButNotWarnings()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var device = new FakeNetworkDevice(channel, FakeNetworkVendor.JuniperJunos) { Hostname = "router-1", Username = "admin" };
        device.Responses["show bad"] = "           ^\r\nsyntax error, expecting <command>.";
        device.Responses["show warning"] = "warning: something to note";
        device.Greet();
        await using var terminal = new SshTerminal(channel);
        var session = await NetworkDeviceSession.InitializeAsync(
            terminal,
            new JuniperJunosProfile(),
            new NetworkDeviceOptions { SuppressPaging = false },
            Timeout()
        );

        var failed = await session.RunCommandAsync("show bad", Timeout());
        var warning = await session.RunCommandAsync("show warning", Timeout());

        Assert.True(failed.IsError);
        Assert.Contains("syntax error", failed.Error);
        Assert.False(warning.IsError);
        Assert.Null(warning.Error);
    }

    [Fact]
    public async Task CiscoIos_Initialize_UsesCiscoPromptsPagingAndConfiguration()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var device = new FakeNetworkDevice(channel, FakeNetworkVendor.CiscoIos) { Hostname = "core-sw.1" };
        device.Greet();
        await using var terminal = new SshTerminal(channel);

        var session = await NetworkDeviceSession.InitializeAsync(
            terminal,
            new CiscoIosProfile(),
            new NetworkDeviceOptions { EnablePassword = "enable" },
            Timeout()
        );

        Assert.Equal(NetworkDeviceMode.Privileged, session.Mode);
        Assert.Equal("core-sw.1", session.Hostname);
        Assert.Equal("core-sw.1#", session.Prompt.Text);
        Assert.Equal(new[] { "enable", "terminal length 0", "terminal pager 0" }, device.ReceivedCommands);

        var prompt = await session.EnterConfigurationModeAsync(Timeout());
        Assert.Equal("core-sw.1(config)#", prompt.Text);
        Assert.Equal(NetworkDeviceMode.Configuration, session.Mode);
    }

    [Fact]
    public async Task CustomProfile_UsesConfiguredPagingAndErrorPatterns()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var device = new FakeNetworkDevice(channel, FakeNetworkVendor.CiscoIos) { Hostname = "acme-1", Privileged = true };
        device.Responses["do thing"] = "FAIL something";
        device.Greet();
        await using var terminal = new SshTerminal(channel);

        var session = await NetworkDeviceSession.InitializeAsync(terminal, new CustomProfile(), cancellationToken: Timeout());

        Assert.Equal(NetworkDeviceMode.Privileged, session.Mode);
        Assert.Equal(new[] { "no pager" }, device.ReceivedCommands);

        var result = await session.RunCommandAsync("do thing", Timeout());
        Assert.True(result.IsError);
        Assert.Equal("FAIL", result.Error);
        await Assert.ThrowsAsync<InvalidOperationException>(() => session.EnterConfigurationModeAsync(Timeout()));
    }

    [Fact]
    public async Task Initialize_CancellationDuringPromptWait_ThrowsOperationCanceledException()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        _ = new FakeNetworkDevice(channel, FakeNetworkVendor.AristaEos);
        await using var terminal = new SshTerminal(channel);
        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(50));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            NetworkDeviceSession.InitializeAsync(
                terminal,
                new AristaEosProfile(),
                new NetworkDeviceOptions { EnablePassword = "enable" },
                cts.Token
            )
        );
    }

    [Fact]
    public async Task CiscoIos_RunCommand_CommandAuthorizationFailed_ReportsError()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var device = new FakeNetworkDevice(channel, FakeNetworkVendor.CiscoIos) { Hostname = "core-sw.1", Privileged = true };
        device.Responses["show run"] = "Command authorization failed.";
        device.Responses["show version"] = "Cisco IOS 15.1";
        device.Greet();
        await using var terminal = new SshTerminal(channel);
        var session = await NetworkDeviceSession.InitializeAsync(
            terminal,
            new CiscoIosProfile(),
            new NetworkDeviceOptions { SuppressPaging = false },
            Timeout()
        );

        var denied = await session.RunCommandAsync("show run", Timeout());
        var ordinary = await session.RunCommandAsync("show version", Timeout());

        Assert.True(denied.IsError);
        Assert.False(denied.Succeeded);
        Assert.Equal("Command authorization failed.", denied.Error);
        Assert.False(ordinary.IsError);
        Assert.True(ordinary.Succeeded);
        Assert.Null(ordinary.Error);
    }

    [Fact]
    public async Task AristaEos_RunCommand_AuthorizationDenied_ReportsError()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var device = new FakeNetworkDevice(channel, FakeNetworkVendor.AristaEos) { Hostname = "leaf-1", Privileged = true };
        device.Responses["commit"] = "% Authorization denied for command 'commit'";
        device.Responses["show version"] = "Arista EOS 4.30";
        device.Greet();
        await using var terminal = new SshTerminal(channel);
        var session = await NetworkDeviceSession.InitializeAsync(
            terminal,
            new AristaEosProfile(),
            new NetworkDeviceOptions { SuppressPaging = false },
            Timeout()
        );

        var denied = await session.RunCommandAsync("commit", Timeout());
        var ordinary = await session.RunCommandAsync("show version", Timeout());

        Assert.True(denied.IsError);
        Assert.False(denied.Succeeded);
        Assert.Equal("% Authorization denied for command 'commit'", denied.Error);
        Assert.False(ordinary.IsError);
        Assert.True(ordinary.Succeeded);
        Assert.Null(ordinary.Error);
    }

    [Theory]
    [InlineData("s1")]
    [InlineData("s2")]
    [InlineData("s2-standby")]
    public async Task AristaEos_Initialize_SupervisorPrompt_CompletesCommandsAndConfiguration(string supervisor)
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var device = new FakeNetworkDevice(channel, FakeNetworkVendor.AristaEos)
        {
            Hostname = "switch",
            Supervisor = supervisor,
            Privileged = true,
        };
        device.Greet();
        await using var terminal = new SshTerminal(channel);

        var session = await NetworkDeviceSession.InitializeAsync(
            terminal,
            new AristaEosProfile(),
            new NetworkDeviceOptions { SuppressPaging = false },
            Timeout()
        );

        Assert.Equal(NetworkDeviceMode.Privileged, session.Mode);
        Assert.Equal("switch", session.Hostname);
        Assert.Equal($"switch({supervisor})#", session.Prompt.Text);

        var result = await session.RunCommandAsync("show version", Timeout());
        Assert.Equal("Arista EOS 4.30", result.Output);

        var configPrompt = await session.EnterConfigurationModeAsync(Timeout());
        Assert.Equal(NetworkDeviceMode.Configuration, configPrompt.Mode);
        Assert.Equal($"switch({supervisor})(config)#", configPrompt.Text);
        Assert.Equal("switch", configPrompt.Hostname);

        var prompt = await session.ExitConfigurationModeAsync(Timeout());
        Assert.Equal(NetworkDeviceMode.Privileged, prompt.Mode);
        Assert.Equal($"switch({supervisor})#", prompt.Text);
        Assert.Equal(new[] { "show version", "configure terminal", "end" }, device.ReceivedCommands);
    }

    [Fact]
    public async Task AristaEos_Initialize_SupervisorUserPrompt_EntersPrivilegedMode()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var device = new FakeNetworkDevice(channel, FakeNetworkVendor.AristaEos) { Hostname = "switch", Supervisor = "s1" };
        device.Greet();
        await using var terminal = new SshTerminal(channel);

        var session = await NetworkDeviceSession.InitializeAsync(
            terminal,
            new AristaEosProfile(),
            new NetworkDeviceOptions { EnablePassword = "enable", SuppressPaging = false },
            Timeout()
        );

        Assert.Equal(NetworkDeviceMode.Privileged, session.Mode);
        Assert.Equal("switch", session.Hostname);
        Assert.Equal("switch(s1)#", session.Prompt.Text);
    }

    [Theory]
    [InlineData("{\"ok\":true,\"items\":[1,2]}", "[edit]")]
    [InlineData("{\"ok\":true,\"context\":\"[edit]\"}", "[edit system]")]
    [InlineData("<reply><ok/></reply>", "{master:0}")]
    public async Task Junos_RunCommand_StructuredOutputWithTrailingContext_ParsesDirectly(string payload, string context)
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var device = new FakeNetworkDevice(channel, FakeNetworkVendor.JuniperJunos) { Hostname = "router-1", Username = "admin" };
        device.Responses["show structured"] = payload;
        device.ResponseContext = context;
        device.Greet();
        await using var terminal = new SshTerminal(channel);
        var session = await NetworkDeviceSession.InitializeAsync(
            terminal,
            new JuniperJunosProfile(),
            new NetworkDeviceOptions { SuppressPaging = false },
            Timeout()
        );

        var result = await session.RunCommandAsync("show structured", Timeout());

        Assert.Equal(payload, result.Output);
        Assert.False(result.IsError);
        if (payload.StartsWith('<'))
            XDocument.Parse(result.Output);
        else
            using (JsonDocument.Parse(result.Output)) { }
    }

    [Fact]
    public async Task Junos_RunCommand_TrailingContextStripping_PreservesUnrelatedPayload()
    {
        const string payload = "line1\r\n[edit]\r\n{\"master\":0}";
        var channel = await TestChannelFactory.OpenChannelAsync();
        var device = new FakeNetworkDevice(channel, FakeNetworkVendor.JuniperJunos) { Hostname = "router-1", Username = "admin" };
        device.Responses["show text"] = payload;
        device.ResponseContext = "{master:0}";
        device.Greet();
        await using var terminal = new SshTerminal(channel);
        var session = await NetworkDeviceSession.InitializeAsync(
            terminal,
            new JuniperJunosProfile(),
            new NetworkDeviceOptions { SuppressPaging = false },
            Timeout()
        );

        var result = await session.RunCommandAsync("show text", Timeout());

        Assert.Equal(payload, result.Output);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task CiscoIos_Initialize_PasswordMatchingPromptText_SucceedsAcrossEchoModes(bool echoPasswords)
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var device = new FakeNetworkDevice(channel, FakeNetworkVendor.CiscoIos)
        {
            Hostname = "Router",
            EnablePassword = "Router#",
            EchoPasswords = echoPasswords,
        };
        device.Greet();
        await using var terminal = new SshTerminal(channel);

        var session = await NetworkDeviceSession.InitializeAsync(
            terminal,
            new CiscoIosProfile(),
            new NetworkDeviceOptions { EnablePassword = "Router#", SuppressPaging = false },
            Timeout()
        );

        Assert.Equal(NetworkDeviceMode.Privileged, session.Mode);
        Assert.Equal("Router#", session.Prompt.Text);
        Assert.Equal(1, device.PasswordAttempts);
    }

    [Fact]
    public async Task Initialize_CustomPromptPatternsWithNumberedBackreference_MatchOriginalInput()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var device = new FakeNetworkDevice(channel, FakeNetworkVendor.AristaEos) { Hostname = "aa" };
        device.Greet();
        await using var terminal = new SshTerminal(channel);

        var session = await NetworkDeviceSession.InitializeAsync(
            terminal,
            new NumberedBackreferenceProfile(),
            new NetworkDeviceOptions { SuppressPaging = false },
            Timeout(2)
        );

        Assert.Equal(NetworkDeviceMode.User, session.Mode);
        Assert.Equal("aa", session.Hostname);
        Assert.Equal("aa>", session.Prompt.Text);
    }

    [Fact]
    public async Task Initialize_CustomPromptPatternWithLookbehind_PreservesOriginalContext()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var device = new FakeNetworkDevice(channel, FakeNetworkVendor.AristaEos) { Hostname = "router-1", Privileged = true };
        device.Greet();
        await using var terminal = new SshTerminal(channel);

        var session = await NetworkDeviceSession.InitializeAsync(
            terminal,
            new LookbehindPromptProfile(),
            new NetworkDeviceOptions { SuppressPaging = false },
            Timeout(2)
        );

        Assert.Equal(NetworkDeviceMode.Privileged, session.Mode);
        Assert.Equal("router-1", session.Hostname);
        Assert.Equal("router-1#", session.Prompt.Text);
    }

    private sealed class NumberedBackreferenceProfile : NetworkDeviceProfile
    {
        public override string Name => "numbered-backref";

        public override IReadOnlyList<NetworkPromptPattern> PromptPatterns { get; } =
            new[]
            {
                new NetworkPromptPattern(NetworkDeviceMode.Privileged, @"^[ \t]*(?<prompt>(?<hostname>[^\s()>#]+)(#))[ \t]*\r?$"),
                new NetworkPromptPattern(NetworkDeviceMode.User, @"^[ \t]*(?<prompt>(?<hostname>([a-z])\1)>)[ \t]*\r?$"),
            };
    }

    private sealed class LookbehindPromptProfile : NetworkDeviceProfile
    {
        public override string Name => "lookbehind-prompt";

        public override IReadOnlyList<NetworkPromptPattern> PromptPatterns { get; } =
            new[]
            {
                new NetworkPromptPattern(NetworkDeviceMode.Privileged, @"(?<=\n)^[ \t]*(?<prompt>(?<hostname>[^\s()>#]+)#)[ \t]*\r?$"),
            };
    }

    private sealed class CustomProfile : NetworkDeviceProfile
    {
        public override string Name => "acme-os";

        public override IReadOnlyList<NetworkPromptPattern> PromptPatterns { get; } =
            new[]
            {
                new NetworkPromptPattern(NetworkDeviceMode.Privileged, @"^[ \t]*(?<prompt>(?<hostname>[^\s()>#]+)#)[ \t]*\r?$"),
                new NetworkPromptPattern(NetworkDeviceMode.User, @"^[ \t]*(?<prompt>(?<hostname>[^\s()>#]+)>)[ \t]*\r?$"),
            };

        public override IReadOnlyList<string> PagingSuppressionCommands { get; } = new[] { "no pager" };
        public override IReadOnlyList<string> CommandErrorPatterns { get; } = new[] { @"^FAIL\b" };
    }
}
