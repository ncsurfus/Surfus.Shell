using Surfus.Shell.Network;

namespace Surfus.Shell.Tests;

public class NetworkDeviceProfileTests
{
    private static CancellationToken Timeout(int seconds = 5) => new CancellationTokenSource(TimeSpan.FromSeconds(seconds)).Token;

    [Fact]
    public void NetworkPromptPattern_RequiresPromptAndHostnameGroups()
    {
        var missingHostname = Assert.Throws<ArgumentException>(() =>
            new NetworkPromptPattern(NetworkDeviceMode.Privileged, @"^[ \t]*(?<prompt>[^\s]+#)[ \t]*\r?$")
        );
        Assert.Contains("hostname", missingHostname.Message, StringComparison.OrdinalIgnoreCase);

        var missingPrompt = Assert.Throws<ArgumentException>(() =>
            new NetworkPromptPattern(NetworkDeviceMode.Privileged, @"^[ \t]*(?<hostname>[^\s]+)#[ \t]*\r?$")
        );
        Assert.Contains("prompt", missingPrompt.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void NetworkPromptPattern_RejectsInvalidRegex()
    {
        Assert.Throws<ArgumentException>(() =>
            new NetworkPromptPattern(NetworkDeviceMode.Privileged, @"^[ \t]*(?<prompt>(?<hostname>[^\s]+#)") // unterminated group
        );
    }

    [Fact]
    public void NetworkPromptPattern_RejectsUndefinedMode()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            new NetworkPromptPattern((NetworkDeviceMode)99, @"^[ \t]*(?<prompt>(?<hostname>[^\s]+)#)[ \t]*\r?$")
        );
    }

    [Fact]
    public void Procedures_RejectInvalidAndMultilineCommands()
    {
        Assert.Throws<ArgumentException>(() => new NetworkEnableProcedure("enable\nextra"));
        Assert.Throws<ArgumentException>(() => new NetworkEnableProcedure("enable\x1b"));
        Assert.Throws<ArgumentException>(() => new NetworkEnableProcedure("enable", "["));
        Assert.Throws<ArgumentException>(() => new NetworkConfigurationProcedure("configure terminal\nnext", "end"));
        Assert.Throws<ArgumentException>(() => new NetworkConfigurationProcedure("configure terminal", "end\nnext"));
    }

    [Fact]
    public async Task Initialize_InvalidCommandErrorPattern_ThrowsArgumentException()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        _ = new FakeNetworkDevice(channel, FakeNetworkVendor.AristaEos);
        await using var terminal = new SshTerminal(channel);

        await Assert.ThrowsAsync<ArgumentException>(() =>
            NetworkDeviceSession.InitializeAsync(terminal, new InvalidErrorPatternProfile(), cancellationToken: Timeout())
        );
    }

    [Fact]
    public async Task Initialize_InvalidTrailingPromptContextPattern_ThrowsArgumentException()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        _ = new FakeNetworkDevice(channel, FakeNetworkVendor.AristaEos);
        await using var terminal = new SshTerminal(channel);

        await Assert.ThrowsAsync<ArgumentException>(() =>
            NetworkDeviceSession.InitializeAsync(terminal, new InvalidContextPatternProfile(), cancellationToken: Timeout())
        );
    }

    [Fact]
    public async Task Initialize_ProfileWithoutPromptPatterns_ThrowsArgumentException()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        _ = new FakeNetworkDevice(channel, FakeNetworkVendor.AristaEos);
        await using var terminal = new SshTerminal(channel);

        await Assert.ThrowsAsync<ArgumentException>(() =>
            NetworkDeviceSession.InitializeAsync(terminal, new EmptyPromptProfile(), cancellationToken: Timeout())
        );
    }

    [Fact]
    public async Task Initialize_EnableProcedureWithoutPrivilegedPromptPattern_ThrowsArgumentException()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        _ = new FakeNetworkDevice(channel, FakeNetworkVendor.AristaEos);
        await using var terminal = new SshTerminal(channel);

        await Assert.ThrowsAsync<ArgumentException>(() =>
            NetworkDeviceSession.InitializeAsync(terminal, new EnableWithoutPrivilegedPatternProfile(), cancellationToken: Timeout())
        );
    }

    [Fact]
    public async Task Initialize_ConfigurationProcedureWithoutConfigurationPromptPattern_ThrowsArgumentException()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        _ = new FakeNetworkDevice(channel, FakeNetworkVendor.AristaEos);
        await using var terminal = new SshTerminal(channel);

        await Assert.ThrowsAsync<ArgumentException>(() =>
            NetworkDeviceSession.InitializeAsync(terminal, new ConfigurationWithoutPatternProfile(), cancellationToken: Timeout())
        );
    }

    [Fact]
    public async Task Initialize_PagingCommandWithNewline_ThrowsArgumentException()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        _ = new FakeNetworkDevice(channel, FakeNetworkVendor.AristaEos);
        await using var terminal = new SshTerminal(channel);

        await Assert.ThrowsAsync<ArgumentException>(() =>
            NetworkDeviceSession.InitializeAsync(terminal, new MultilinePagingProfile(), cancellationToken: Timeout())
        );
    }

    [Fact]
    public async Task RunCommand_RejectsMultilineAndEmptyCommands()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var device = new FakeNetworkDevice(channel, FakeNetworkVendor.AristaEos) { Privileged = true };
        device.Greet();
        await using var terminal = new SshTerminal(channel);
        var session = await NetworkDeviceSession.InitializeAsync(
            terminal,
            new AristaEosProfile(),
            new NetworkDeviceOptions { SuppressPaging = false },
            Timeout()
        );

        await Assert.ThrowsAsync<ArgumentException>(() => session.RunCommandAsync("", Timeout()));
        await Assert.ThrowsAsync<ArgumentException>(() => session.RunCommandAsync("show\nversion", Timeout()));
        await Assert.ThrowsAsync<ArgumentException>(() => session.RunCommandAsync("show\x03version", Timeout()));
        await Assert.ThrowsAsync<ArgumentException>(() => session.RunCommandAsync("show\x1bversion", Timeout()));
        await Assert.ThrowsAsync<ArgumentException>(() => session.RunCommandAsync("show\0version", Timeout()));
        await Assert.ThrowsAsync<ArgumentException>(() => session.RunCommandAsync("show\u2028version", Timeout()));
        Assert.Empty(device.ReceivedCommands);
    }

    private const string PrivilegedPattern = @"^[ \t]*(?<prompt>(?<hostname>[^\s()>#]+)#)[ \t]*\r?$";
    private const string UserPattern = @"^[ \t]*(?<prompt>(?<hostname>[^\s()>#]+)>)[ \t]*\r?$";

    private sealed class EmptyPromptProfile : NetworkDeviceProfile
    {
        public override string Name => "empty";
        public override IReadOnlyList<NetworkPromptPattern> PromptPatterns { get; } = Array.Empty<NetworkPromptPattern>();
    }

    private sealed class EnableWithoutPrivilegedPatternProfile : NetworkDeviceProfile
    {
        public override string Name => "no-privileged";
        public override IReadOnlyList<NetworkPromptPattern> PromptPatterns { get; } =
            new[] { new NetworkPromptPattern(NetworkDeviceMode.User, UserPattern) };
        public override NetworkEnableProcedure? EnableProcedure { get; } = new("enable");
    }

    private sealed class ConfigurationWithoutPatternProfile : NetworkDeviceProfile
    {
        public override string Name => "no-config-prompt";
        public override IReadOnlyList<NetworkPromptPattern> PromptPatterns { get; } =
            new[] { new NetworkPromptPattern(NetworkDeviceMode.Privileged, PrivilegedPattern) };
        public override NetworkConfigurationProcedure? ConfigurationProcedure { get; } = new("configure terminal", "end");
    }

    private sealed class InvalidErrorPatternProfile : NetworkDeviceProfile
    {
        public override string Name => "invalid-error-pattern";
        public override IReadOnlyList<NetworkPromptPattern> PromptPatterns { get; } =
            new[] { new NetworkPromptPattern(NetworkDeviceMode.Privileged, PrivilegedPattern) };
        public override IReadOnlyList<string> CommandErrorPatterns { get; } = new[] { "[" };
    }

    private sealed class InvalidContextPatternProfile : NetworkDeviceProfile
    {
        public override string Name => "invalid-context-pattern";
        public override IReadOnlyList<NetworkPromptPattern> PromptPatterns { get; } =
            new[] { new NetworkPromptPattern(NetworkDeviceMode.Privileged, PrivilegedPattern) };
        public override IReadOnlyList<string> TrailingPromptContextPatterns { get; } = new[] { "[" };
    }

    private sealed class MultilinePagingProfile : NetworkDeviceProfile
    {
        public override string Name => "multiline-paging";
        public override IReadOnlyList<NetworkPromptPattern> PromptPatterns { get; } =
            new[] { new NetworkPromptPattern(NetworkDeviceMode.Privileged, PrivilegedPattern) };
        public override IReadOnlyList<string> PagingSuppressionCommands { get; } = new[] { "terminal length 0\nshow version" };
    }
}
