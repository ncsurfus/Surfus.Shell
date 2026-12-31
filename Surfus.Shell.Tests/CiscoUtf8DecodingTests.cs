using System.Text;
using Surfus.Shell.Cisco;

namespace Surfus.Shell.Tests;

public class CiscoUtf8DecodingTests
{
    private static (SshChannel Channel, SshTerminal Terminal) CreateTerminal()
    {
        var channel = new SshChannel(0);
        return (channel, new SshTerminal(channel));
    }

    private static void Push(SshChannel channel, ReadOnlySpan<byte> bytes) =>
        channel.Stdout.Push(TestMessageFactory.CreateChannelData(bytes));

    [Fact]
    public async Task ReadAsync_MultiByteCharacterSplitAcrossReads_DecodesCorrectly()
    {
        var (channel, terminal) = CreateTerminal();
        await using var _ = terminal;
        var euro = Encoding.UTF8.GetBytes("€");
        Push(channel, euro.AsSpan(0, 1));
        Push(channel, euro.AsSpan(1));
        channel.Stdout.Complete();

        Assert.Equal("€", await terminal.ReadAsync(CancellationToken.None));
    }

    [Fact]
    public async Task ReadAsync_CharacterSplitAcrossReads_PreservesContinuationForNextRead()
    {
        var (channel, terminal) = CreateTerminal();
        await using var _ = terminal;
        var bytes = Encoding.UTF8.GetBytes("Router# café");
        var split = Array.IndexOf(bytes, (byte)0xC3) + 1;
        Push(channel, bytes.AsSpan(0, split));
        Push(channel, bytes.AsSpan(split));
        channel.Stdout.Complete();

        var first = await terminal.ReadAsync(CancellationToken.None);
        var second = await terminal.ReadAsync(CancellationToken.None);

        Assert.Equal("Router# café", first + second);
    }

    [Fact]
    public async Task ExpectAsync_CharacterSplitAcrossReads_MatchesDecodedText()
    {
        var (channel, terminal) = CreateTerminal();
        await using var _ = terminal;
        var bytes = Encoding.UTF8.GetBytes("Router# café\r\n");
        var split = Array.IndexOf(bytes, (byte)0xC3) + 1;
        Push(channel, bytes.AsSpan(0, split));
        Push(channel, bytes.AsSpan(split));
        channel.Stdout.Complete();

        Assert.Equal("Router# café", await terminal.ExpectAsync("café", CancellationToken.None));
    }

    [Fact]
    public async Task ExpectRegexMatchAsync_CharacterSplitAcrossReads_MatchesDecodedText()
    {
        var (channel, terminal) = CreateTerminal();
        await using var _ = terminal;
        var bytes = Encoding.UTF8.GetBytes("Router# café\r\nRouter# ");
        var split = Array.IndexOf(bytes, (byte)0xC3) + 1;
        Push(channel, bytes.AsSpan(0, split));
        Push(channel, bytes.AsSpan(split));
        channel.Stdout.Complete();

        var match = await terminal.ExpectRegexMatchAsync("café", CancellationToken.None);
        Assert.Equal("café", match.Value);
    }

    [Fact]
    public async Task ExpectRegexMatchAsync_MultiByteLeftoverAfterMatch_NextReadDecodesIt()
    {
        var (channel, terminal) = CreateTerminal();
        await using var _ = terminal;
        Push(channel, Encoding.UTF8.GetBytes("MATCH€tail"));
        channel.Stdout.Complete();

        var match = await terminal.ExpectRegexMatchAsync("MATCH", CancellationToken.None);

        Assert.Equal("MATCH", match.Value);
        Assert.Equal("€tail", await terminal.ReadAsync(CancellationToken.None));
    }

    [Fact]
    public async Task ExpectAsync_PartialCharacterLeftoverAfterMatch_CompletesOnNextRead()
    {
        var (channel, terminal) = CreateTerminal();
        await using var _ = terminal;
        var bytes = Encoding.UTF8.GetBytes("MATCHé");
        var split = Array.IndexOf(bytes, (byte)0xC3) + 1;
        Push(channel, bytes.AsSpan(0, split));
        Push(channel, bytes.AsSpan(split));
        channel.Stdout.Complete();

        var matched = await terminal.ExpectAsync("MATCH", CancellationToken.None);

        Assert.Equal("MATCH", matched);
        Assert.Equal("é", await terminal.ReadAsync(CancellationToken.None));
    }
}
