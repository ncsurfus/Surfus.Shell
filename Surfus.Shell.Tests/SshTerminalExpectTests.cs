using System.IO;
using System.Text;
using System.Text.RegularExpressions;
using Surfus.Shell;
using Surfus.Shell.Exceptions;

namespace Surfus.Shell.Tests;

public class SshTerminalExpectTests
{
    private const int MaxAccumulatedTextLength = 128 * 1024;

    private static (SshChannel Channel, SshTerminal Terminal) CreateTerminal()
    {
        var channel = new SshChannel(0);
        return (channel, new SshTerminal(channel));
    }

    private static void Push(SshChannel channel, ReadOnlySpan<byte> bytes) =>
        channel.Stdout.Push(TestMessageFactory.CreateChannelData(bytes));

    private static void Push(SshChannel channel, string text) => Push(channel, Encoding.UTF8.GetBytes(text));

    [Fact]
    public async Task ExpectAsync_LiteralSplitAcrossReads_ReturnsThroughMatchAndLeavesTrailingBytes()
    {
        var (channel, terminal) = CreateTerminal();
        await using var _ = terminal;
        Push(channel, "pro");
        Push(channel, "mpt-tail");

        Assert.Equal("prompt", await terminal.ExpectAsync("prompt", CancellationToken.None));
        Assert.Equal("-tail", await terminal.ExpectAsync("-tail", CancellationToken.None));
    }

    [Fact]
    public async Task ExpectRegexMatchAsync_PatternSplitAcrossReads_ReturnsMatchAndLeavesTrailingBytes()
    {
        var (channel, terminal) = CreateTerminal();
        await using var _ = terminal;
        Push(channel, "Router");
        Push(channel, "#\r\nnext-prompt");

        var match = await terminal.ExpectRegexMatchAsync(@"Router#\r\n", CancellationToken.None);

        Assert.Equal("Router#\r\n", match.Value);
        Assert.Equal(0, match.Index);
        Assert.Equal("next-prompt", await terminal.ExpectAsync("next-prompt", CancellationToken.None));
    }

    [Fact]
    public async Task ExpectRegexMatchAsync_WithOptions_HonorsOptionsAcrossReads()
    {
        var (channel, terminal) = CreateTerminal();
        await using var _ = terminal;
        Push(channel, "banner\r\nROU");
        Push(channel, "TER#tail");

        var match = await terminal.ExpectRegexMatchAsync(
            "^router#",
            RegexOptions.IgnoreCase | RegexOptions.Multiline,
            CancellationToken.None
        );

        Assert.Equal("ROUTER#", match.Value);
        Assert.Equal("tail", await terminal.ExpectAsync("tail", CancellationToken.None));
    }

    [Fact]
    public async Task ExpectAsync_SplitUtf8_MatchesLiteralAndPreservesTail()
    {
        var (channel, terminal) = CreateTerminal();
        await using var _ = terminal;
        var bytes = Encoding.UTF8.GetBytes("Router# café€tail");
        var euroStart = Array.IndexOf(bytes, (byte)0xE2);
        Push(channel, bytes.AsSpan(0, euroStart + 1));
        Push(channel, bytes.AsSpan(euroStart + 1));

        Assert.Equal("Router# café€", await terminal.ExpectAsync("café€", CancellationToken.None));
        Assert.Equal("tail", await terminal.ExpectAsync("tail", CancellationToken.None));
    }

    [Fact]
    public async Task ExpectRegexMatchAsync_SplitUtf8_MatchesRegexAndPreservesTail()
    {
        var (channel, terminal) = CreateTerminal();
        await using var _ = terminal;
        var bytes = Encoding.UTF8.GetBytes("Router# café€tail");
        var eAcuteStart = Array.IndexOf(bytes, (byte)0xC3);
        Push(channel, bytes.AsSpan(0, eAcuteStart + 1));
        Push(channel, bytes.AsSpan(eAcuteStart + 1));

        var match = await terminal.ExpectRegexMatchAsync(@"café\d*€", CancellationToken.None);

        Assert.Equal("café€", match.Value);
        Assert.Equal("tail", await terminal.ExpectAsync("tail", CancellationToken.None));
    }

    [Fact]
    public async Task ExpectAsync_TrailingBytesInSameRead_AreConsumedExactlyOnce()
    {
        var (channel, terminal) = CreateTerminal();
        await using var _ = terminal;
        Push(channel, "A1B2C");

        Assert.Equal("A", await terminal.ExpectAsync("A", CancellationToken.None));
        Assert.Equal("1B2", await terminal.ExpectAsync("2", CancellationToken.None));
        Assert.Equal("C", await terminal.ExpectAsync("C", CancellationToken.None));

        Push(channel, "C");
        Assert.Equal("C", await terminal.ExpectAsync("C", CancellationToken.None));
    }

    [Fact]
    public async Task ExpectRegexMatchAsync_TrailingBytesAfterRegexMatch_ReturnedExactlyOnce()
    {
        var (channel, terminal) = CreateTerminal();
        await using var _ = terminal;
        Push(channel, "PROMPT#first");

        var match = await terminal.ExpectRegexMatchAsync("PROMPT#", CancellationToken.None);
        Assert.Equal("PROMPT#", match.Value);

        Push(channel, "second");
        Assert.Equal("first", await terminal.ExpectAsync("first", CancellationToken.None));
        Assert.Equal("second", await terminal.ExpectAsync("second", CancellationToken.None));
    }

    [Fact]
    public async Task ExpectAsync_PreCanceledToken_DoesNotConsumePendingData()
    {
        var (channel, terminal) = CreateTerminal();
        await using var _ = terminal;
        Push(channel, "TOKEN-tail");
        Assert.Equal("TOKEN", await terminal.ExpectAsync("TOKEN", CancellationToken.None));

        using var canceled = new CancellationTokenSource();
        canceled.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => terminal.ExpectAsync("-tail", canceled.Token));

        Assert.Equal("-tail", await terminal.ExpectAsync("-tail", CancellationToken.None));
    }

    [Fact]
    public async Task ExpectRegexMatchAsync_PreCanceledToken_DoesNotConsumePendingData()
    {
        var (channel, terminal) = CreateTerminal();
        await using var _ = terminal;
        Push(channel, "TOKEN-tail");
        var match = await terminal.ExpectRegexMatchAsync("TOKEN", CancellationToken.None);
        Assert.Equal("TOKEN", match.Value);

        using var canceled = new CancellationTokenSource();
        canceled.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => terminal.ExpectRegexMatchAsync("-tail", canceled.Token));

        Assert.Equal("-tail", await terminal.ExpectAsync("-tail", CancellationToken.None));
    }

    [Fact]
    public async Task ExpectAsync_CancellationWhileWaiting_ThrowsAndLeavesTerminalUsable()
    {
        var (channel, terminal) = CreateTerminal();
        await using var _ = terminal;
        using var waiting = new CancellationTokenSource();

        var pending = terminal.ExpectAsync("never", waiting.Token);
        waiting.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => pending.WaitAsync(TimeSpan.FromSeconds(5)));

        Push(channel, "AFTER");
        Assert.Equal("AFTER", await terminal.ExpectAsync("AFTER", CancellationToken.None));
    }

    [Fact]
    public async Task ExpectAsync_EndOfStream_PreservesAccumulatedBytes()
    {
        var (channel, terminal) = CreateTerminal();
        await using var _ = terminal;
        Push(channel, "ABC");
        channel.Stdout.Complete();

        await Assert.ThrowsAsync<EndOfStreamException>(() => terminal.ExpectAsync("XYZ", CancellationToken.None));

        Assert.Equal("AB", await terminal.ExpectAsync("AB", CancellationToken.None));
        Assert.Equal("C", await terminal.ExpectAsync("C", CancellationToken.None));
    }

    [Fact]
    public async Task ExpectRegexMatchAsync_EndOfStreamBeforeMatch_Throws()
    {
        var (channel, terminal) = CreateTerminal();
        await using var _ = terminal;
        Push(channel, "partial");
        channel.Stdout.Complete();

        await Assert.ThrowsAsync<EndOfStreamException>(() => terminal.ExpectRegexMatchAsync("prompt#", CancellationToken.None));
    }

    [Fact]
    public async Task ExpectAsync_IncompleteUtf8AtEndOfStream_PreservesFlushedReplacement()
    {
        var (channel, terminal) = CreateTerminal();
        await using var _ = terminal;
        Push(channel, [.. Encoding.UTF8.GetBytes("payload"), 0xE2]);
        channel.Stdout.Complete();

        await Assert.ThrowsAsync<EndOfStreamException>(() => terminal.ExpectAsync("missing", CancellationToken.None));

        Assert.Equal("payload\uFFFD", await terminal.ExpectAsync("payload\uFFFD", CancellationToken.None));
    }

    [Fact]
    public async Task ExpectRegexMatchAsync_IncompleteUtf8AtEndOfStream_MatchesFlushedReplacement()
    {
        var (channel, terminal) = CreateTerminal();
        await using var _ = terminal;
        Push(channel, [.. Encoding.UTF8.GetBytes("payload"), 0xE2]);
        channel.Stdout.Complete();

        var match = await terminal.ExpectRegexMatchAsync("payload\uFFFD", CancellationToken.None);

        Assert.Equal("payload\uFFFD", match.Value);
    }

    [Fact]
    public async Task ReadAsync_IncompleteUtf8AtEndOfStream_ReturnsReplacementCharacter()
    {
        var (channel, terminal) = CreateTerminal();
        await using var _ = terminal;
        Push(channel, [.. Encoding.UTF8.GetBytes("payload"), 0xE2]);
        channel.Stdout.Complete();

        Assert.Equal("payload", await terminal.ReadAsync(CancellationToken.None));
        Assert.Equal("\uFFFD", await terminal.ReadAsync(CancellationToken.None));
    }

    [Fact]
    public async Task ExpectAsync_MatchEndingAtLimitAcrossReadBoundary_SucceedsAndKeepsTrailingOnce()
    {
        var (channel, terminal) = CreateTerminal();
        await using var _ = terminal;
        var prefix = new string('a', MaxAccumulatedTextLength - 3);
        var trailing = new string('b', 4093);
        Push(channel, prefix);
        Push(channel, "END" + trailing);

        var result = await terminal.ExpectAsync("END", CancellationToken.None);

        Assert.Equal(prefix + "END", result);
        Assert.Equal(MaxAccumulatedTextLength, result.Length);
        Assert.Equal(trailing, await terminal.ExpectAsync(trailing, CancellationToken.None));

        Push(channel, "next");
        Assert.Equal("next", await terminal.ExpectAsync("next", CancellationToken.None));
    }

    [Fact]
    public async Task ExpectRegexMatchAsync_MatchEndingAtLimitAcrossReadBoundary_SucceedsAndKeepsTrailingOnce()
    {
        var (channel, terminal) = CreateTerminal();
        await using var _ = terminal;
        var prefix = new string('a', MaxAccumulatedTextLength - 3);
        var trailing = new string('b', 4093);
        Push(channel, prefix);
        Push(channel, "END" + trailing);

        var match = await terminal.ExpectRegexMatchAsync("END", CancellationToken.None);

        Assert.Equal("END", match.Value);
        Assert.Equal(MaxAccumulatedTextLength - 3, match.Index);
        Assert.Equal(trailing, await terminal.ExpectAsync(trailing, CancellationToken.None));

        Push(channel, "next");
        Assert.Equal("next", await terminal.ExpectAsync("next", CancellationToken.None));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Expect_MatchEndingBeyondLimit_ThrowsAndDiscardsAccumulatedText(bool useRegex)
    {
        var (channel, terminal) = CreateTerminal();
        await using var _ = terminal;
        var prefix = new string('a', MaxAccumulatedTextLength - 2);
        Push(channel, prefix);
        Push(channel, "END" + new string('b', 4093));

        await Assert.ThrowsAsync<SshException>(() =>
            useRegex
                ? (Task)terminal.ExpectRegexMatchAsync("END", CancellationToken.None)
                : terminal.ExpectAsync("END", CancellationToken.None)
        );

        Push(channel, "RECOVERED");
        Assert.Equal("RECOVERED", await terminal.ExpectAsync("RECOVERED", CancellationToken.None));
    }

    [Fact]
    public async Task ExpectAsync_MatchEndingInsideSurrogatePair_ConsumesWholeScalarAndPreservesTail()
    {
        var (channel, terminal) = CreateTerminal();
        await using var _ = terminal;
        Push(channel, "A😀tail");

        var matched = await terminal.ExpectAsync("A\uD83D", CancellationToken.None);

        Assert.Equal("A😀", matched);
        Assert.Equal("tail", await terminal.ExpectAsync("tail", CancellationToken.None));
    }

    [Fact]
    public async Task ExpectRegexMatchAsync_MatchEndingInsideSurrogatePair_ConsumesWholeScalarAndPreservesTail()
    {
        var (channel, terminal) = CreateTerminal();
        await using var _ = terminal;
        Push(channel, "A😀tail");

        var match = await terminal.ExpectRegexMatchAsync("A\\uD83D", CancellationToken.None);

        Assert.Equal("A\uD83D", match.Value);
        Assert.Equal("tail", await terminal.ExpectAsync("tail", CancellationToken.None));
    }

    [Fact]
    public async Task ExpectAsync_NonAsciiLimitCountsUtf16UnitsNotBytes()
    {
        var (channel, terminal) = CreateTerminal();
        await using var _ = terminal;
        var prefix = "é" + string.Concat(Enumerable.Repeat("😀", (MaxAccumulatedTextLength - 4) / 2));
        Assert.Equal(MaxAccumulatedTextLength - 3, prefix.Length);
        Assert.True(Encoding.UTF8.GetByteCount(prefix) > MaxAccumulatedTextLength);
        Push(channel, prefix + "END" + "tail");

        var result = await terminal.ExpectAsync("END", CancellationToken.None);

        Assert.Equal(prefix + "END", result);
        Assert.Equal(MaxAccumulatedTextLength, result.Length);
        Assert.Equal("tail", await terminal.ExpectAsync("tail", CancellationToken.None));

        Push(channel, "next");
        Assert.Equal("next", await terminal.ExpectAsync("next", CancellationToken.None));
    }

    [Fact]
    public async Task ExpectAsync_NonAsciiMatchEndingBeyondUtf16Limit_Throws()
    {
        var (channel, terminal) = CreateTerminal();
        await using var _ = terminal;
        var prefix = "é" + string.Concat(Enumerable.Repeat("😀", (MaxAccumulatedTextLength - 4) / 2)) + "x";
        Push(channel, prefix + "END");

        await Assert.ThrowsAsync<SshException>(() => terminal.ExpectAsync("END", CancellationToken.None));

        Push(channel, "RECOVERED");
        Assert.Equal("RECOVERED", await terminal.ExpectAsync("RECOVERED", CancellationToken.None));
    }

    [Fact]
    public async Task ExpectRegexMatchAsync_Timeout_IsSanitizedAndDropsTimedOutBuffer()
    {
        var (channel, terminal) = CreateTerminal();
        await using var _ = terminal;
        var syntheticInput = new string('a', 4080) + "!SYNTHETIC_INPUT";
        Push(channel, syntheticInput);
        Push(channel, "RECOVERED");

        var ex = await Assert.ThrowsAsync<SshException>(() =>
            terminal.ExpectRegexMatchAsync("^(?<SYNTHETIC_PATTERN>a+)+$", CancellationToken.None)
        );

        Assert.Equal("Timed out while matching terminal output.", ex.Message);
        Assert.DoesNotContain("SYNTHETIC", ex.Message);
        Assert.Null(ex.InnerException);
        Assert.Equal("RECOVERED", await terminal.ExpectAsync("RECOVERED", CancellationToken.None));
    }
}
