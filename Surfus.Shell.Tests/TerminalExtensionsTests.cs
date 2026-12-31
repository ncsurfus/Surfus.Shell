using System.IO;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Surfus.Shell.Cisco;

namespace Surfus.Shell.Tests;

public class TerminalExtensionsTests
{
    // Same prompt pattern CiscoExtensions uses to find the device prompt.
    private const string CiscoPromptPattern =
        @"^\s?(?<fullPrompt>(?<hostname>[^>\#\s]+)((?<user>>)|(?<privileged>\#)))\s*(?=a bcdef)";

    private static (SshChannel Channel, SshTerminal Terminal) CreateTerminal()
    {
        var channel = new SshChannel(0);
        return (channel, new SshTerminal(channel));
    }

    private static void Push(SshChannel channel, string text) =>
        channel.Stdout.Push(TestMessageFactory.CreateChannelData(Encoding.UTF8.GetBytes(text)));

    [Fact]
    public async Task ExpectAsync_OneEventWithMatchAndTrailingPrompt_NextExpectFindsPrompt()
    {
        var (channel, terminal) = CreateTerminal();
        await using var _ = terminal;
        Push(channel, "ab cdef\r\nRouter#a bcdef");

        var echo = await terminal.ExpectAsync("ab cdef", CancellationToken.None);
        Assert.Equal("ab cdef", echo);

        var prompt = await terminal.ExpectRegexMatchAsync(CiscoPromptPattern, RegexOptions.Multiline, CancellationToken.None);
        Assert.Equal("Router#", prompt.Groups["fullPrompt"].Value);
        Assert.Equal("Router", prompt.Groups["hostname"].Value);
        Assert.True(prompt.Groups["privileged"].Success);

        var tail = await terminal.ExpectAsync("a bcdef", CancellationToken.None);
        Assert.Equal("a bcdef", tail);
    }

    [Fact]
    public async Task ExpectRegexMatch_OneEventWithMatchAndTrailingData_NextReadReturnsTrailing()
    {
        var (channel, terminal) = CreateTerminal();
        await using var _ = terminal;
        Push(channel, "MATCHtail");

        var match = await terminal.ExpectRegexMatchAsync("MATCH", CancellationToken.None);
        Assert.Equal("MATCH", match.Value);

        Assert.Equal("tail", await terminal.ReadAsync(CancellationToken.None));
    }

    [Fact]
    public async Task ReadAsync_ReturnsLeftover_ThenReadsFromStream()
    {
        var (channel, terminal) = CreateTerminal();
        await using var _ = terminal;
        Push(channel, "FIRSTMATCHsecond");

        Assert.Equal("FIRSTMATCH", await terminal.ExpectAsync("MATCH", CancellationToken.None));
        Assert.Equal("second", await terminal.ReadAsync(CancellationToken.None));

        Push(channel, "third");
        Assert.Equal("third", await terminal.ReadAsync(CancellationToken.None));
    }

    [Fact]
    public async Task ExpectAsync_DoesNotReturnConsumedOrStaleData()
    {
        var (channel, terminal) = CreateTerminal();
        await using var _ = terminal;
        Push(channel, "AAA");
        Push(channel, "BBB");
        Push(channel, "CCC");

        Assert.Equal("AAA", await terminal.ExpectAsync("AAA", CancellationToken.None));
        Assert.Equal("BBB", await terminal.ExpectAsync("BBB", CancellationToken.None));
        Assert.Equal("CCC", await terminal.ReadAsync(CancellationToken.None));
    }

    [Fact]
    public async Task EchoThenPrompt_CiscoSequence_PreservesDataAcrossEvents()
    {
        var (channel, terminal) = CreateTerminal();
        await using var _ = terminal;

        // Server echoes the probe and writes its prompt in one read.
        Push(channel, "ab cdef\r\n% Unknown command: ab cdef\r\nRouter>");
        Assert.Equal("ab cdef", await terminal.ExpectAsync("ab cdef", CancellationToken.None));

        // Client writes the second half; server echoes it in a later read.
        Push(channel, "a bcdef");
        var prompt = await terminal.ExpectRegexMatchAsync(CiscoPromptPattern, RegexOptions.Multiline, CancellationToken.None);
        Assert.Equal("Router>", prompt.Groups["fullPrompt"].Value);
        Assert.True(prompt.Groups["user"].Success);

        // Client sends newline; echo, error output and the next prompt follow.
        Push(channel, "\n\r\n% Unknown command: a bcdef\r\nRouter>");
        var validated = await terminal.ExpectAsync(prompt.Groups["fullPrompt"].Value, CancellationToken.None);
        Assert.Equal("a bcdef\n\r\n% Unknown command: a bcdef\r\nRouter>", validated);
    }
}
