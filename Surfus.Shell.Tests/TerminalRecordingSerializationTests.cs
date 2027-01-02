using System.IO;
using System.Text;
using Surfus.Shell;

namespace Surfus.Shell.Tests;

public class TerminalRecordingSerializationTests
{
    [Fact]
    public async Task SaveAndLoad_RoundTripsAllEventTypesAndMetadata()
    {
        var recording = new TerminalRecording(
            "xterm-256color",
            120,
            40,
            [
                TerminalRecordingEvent.Output(TimeSpan.Zero, "\x1b[2J"u8),
                TerminalRecordingEvent.Error(TimeSpan.FromMilliseconds(12), "warn"u8),
                TerminalRecordingEvent.Input(TimeSpan.FromMilliseconds(25), "ls\r"u8),
                TerminalRecordingEvent.Resize(TimeSpan.FromMilliseconds(50), 132, 43),
            ],
            TimeSpan.FromMilliseconds(75),
            isTruncated: true
        );

        await using var stream = new MemoryStream();
        await recording.SaveAsync(stream);
        stream.Position = 0;
        var loaded = await TerminalRecording.LoadAsync(stream);

        Assert.Equal(recording.TerminalType, loaded.TerminalType);
        Assert.Equal(recording.Columns, loaded.Columns);
        Assert.Equal(recording.Rows, loaded.Rows);
        Assert.Equal(recording.Duration, loaded.Duration);
        Assert.Equal(recording.IsTruncated, loaded.IsTruncated);
        Assert.Equal(recording.Events.Count, loaded.Events.Count);
        for (var i = 0; i < recording.Events.Count; i++)
        {
            Assert.Equal(recording.Events[i].Offset, loaded.Events[i].Offset);
            Assert.Equal(recording.Events[i].Type, loaded.Events[i].Type);
            Assert.Equal(recording.Events[i].Columns, loaded.Events[i].Columns);
            Assert.Equal(recording.Events[i].Rows, loaded.Events[i].Rows);
            Assert.True(recording.Events[i].Data.Span.SequenceEqual(loaded.Events[i].Data.Span));
        }
    }

    [Fact]
    public async Task LoadAsync_RejectsMalformedOrUnsupportedRecordings()
    {
        string[] invalidPayloads =
        [
            "",
            "not json",
            """{"format":"other","version":1,"terminalType":"xterm","columns":80,"rows":24,"durationTicks":0,"truncated":false,"events":[]}""",
            """{"format":"surfus-shell-terminal-recording","version":2,"terminalType":"xterm","columns":80,"rows":24,"durationTicks":0,"truncated":false,"events":[]}""",
            """{"format":"surfus-shell-terminal-recording","version":1,"terminalType":"xterm","columns":80,"rows":24,"durationTicks":0,"truncated":false,"events":null}""",
            """{"format":"surfus-shell-terminal-recording","version":1,"terminalType":"xterm","rows":24,"durationTicks":0,"truncated":false,"events":[]}""",
            """{"format":"surfus-shell-terminal-recording","version":1,"terminalType":"xterm","columns":80,"durationTicks":0,"truncated":false,"events":[]}""",
            """{"format":"surfus-shell-terminal-recording","version":1,"terminalType":"xterm","columns":80,"rows":24,"truncated":false,"events":[]}""",
            """{"format":"surfus-shell-terminal-recording","version":1,"terminalType":"xterm","columns":80,"rows":24,"durationTicks":0,"events":[]}""",
            """{"format":"surfus-shell-terminal-recording","version":1,"terminalType":"xterm","columns":0,"rows":24,"durationTicks":0,"truncated":false,"events":[]}""",
            """{"format":"surfus-shell-terminal-recording","version":1,"terminalType":"xterm","columns":80,"rows":65536,"durationTicks":0,"truncated":false,"events":[]}""",
            """{"format":"surfus-shell-terminal-recording","version":1,"terminalType":"xterm","columns":80,"rows":24,"durationTicks":0,"truncated":false,"events":[{"offsetTicks":0,"type":"output","data":""}]}""",
            """{"format":"surfus-shell-terminal-recording","version":1,"terminalType":"xterm","columns":80,"rows":24,"durationTicks":0,"truncated":false,"events":[{"offsetTicks":0,"type":"output","data":"YQ==","columns":80}]}""",
            """{"format":"surfus-shell-terminal-recording","version":1,"terminalType":"xterm","columns":80,"rows":24,"durationTicks":0,"truncated":false,"events":[{"offsetTicks":0,"type":"output","data":"!!!"}]}""",
            """{"format":"surfus-shell-terminal-recording","version":1,"terminalType":"xterm","columns":80,"rows":24,"durationTicks":0,"truncated":false,"events":[{"offsetTicks":0,"type":"resize"}]}""",
            """{"format":"surfus-shell-terminal-recording","version":1,"terminalType":"xterm","columns":80,"rows":24,"durationTicks":0,"truncated":false,"events":[{"offsetTicks":0,"type":"resize","columns":0,"rows":24}]}""",
            """{"format":"surfus-shell-terminal-recording","version":1,"terminalType":"xterm","columns":80,"rows":24,"durationTicks":0,"truncated":false,"events":[{"offsetTicks":0,"type":"resize","columns":80,"rows":24,"data":""}]}""",
            """{"format":"surfus-shell-terminal-recording","version":1,"terminalType":"xterm","columns":80,"rows":24,"durationTicks":10,"truncated":false,"events":[{"offsetTicks":5,"type":"output","data":"YQ=="},{"offsetTicks":4,"type":"output","data":"Yg=="}]}""",
            """{"format":"surfus-shell-terminal-recording","version":1,"terminalType":"xterm","columns":80,"rows":24,"durationTicks":0,"truncated":false,"events":[{"offsetTicks":0,"type":"unknown","data":"YQ=="}]}""",
        ];

        foreach (var payload in invalidPayloads)
        {
            await using var stream = new MemoryStream(Encoding.UTF8.GetBytes(payload));
            await Assert.ThrowsAsync<InvalidDataException>(() => TerminalRecording.LoadAsync(stream));
        }
    }

    [Fact]
    public async Task LoadAsync_RejectsStreamLargerThanLimit()
    {
        var recording = new TerminalRecording("xterm", 80, 24, [TerminalRecordingEvent.Output(TimeSpan.Zero, "hello"u8)]);
        await using var stream = new MemoryStream();
        await recording.SaveAsync(stream);
        stream.Position = 0;

        await Assert.ThrowsAsync<InvalidDataException>(() => TerminalRecording.LoadAsync(stream, maxSerializedBytes: 16));
    }

    [Fact]
    public async Task LoadAsync_RejectsEventAndDecodedSizeLimits()
    {
        var recording = new TerminalRecording(
            "xterm",
            80,
            24,
            [TerminalRecordingEvent.Output(TimeSpan.Zero, "abc"u8), TerminalRecordingEvent.Output(TimeSpan.FromMilliseconds(1), "def"u8)]
        );
        await using var source = new MemoryStream();
        await recording.SaveAsync(source);
        var bytes = source.ToArray();

        await using var eventLimited = new MemoryStream(bytes);
        await Assert.ThrowsAsync<InvalidDataException>(() => TerminalRecording.LoadAsync(eventLimited, maxEvents: 1));

        await using var sizeLimited = new MemoryStream(bytes);
        await Assert.ThrowsAsync<InvalidDataException>(() => TerminalRecording.LoadAsync(sizeLimited, maxDecodedBytes: 5));
    }

    [Fact]
    public async Task LoadAsync_RejectsLimitsAboveStreamCapacity()
    {
        await using var stream = new MemoryStream(Encoding.UTF8.GetBytes("{}"));
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() =>
            TerminalRecording.LoadAsync(stream, maxSerializedBytes: TerminalRecording.MaxSerializedBytesLimit + 1)
        );
    }

    [Fact]
    public async Task LoadAsync_RejectsDurationBeyondLimit()
    {
        var recording = new TerminalRecording(
            "xterm",
            80,
            24,
            [TerminalRecordingEvent.Output(TimeSpan.FromSeconds(2), "a"u8)],
            TimeSpan.FromSeconds(2)
        );
        await using var stream = new MemoryStream();
        await recording.SaveAsync(stream);
        var bytes = stream.ToArray();

        await using var overDuration = new MemoryStream(bytes);
        await Assert.ThrowsAsync<InvalidDataException>(() =>
            TerminalRecording.LoadAsync(overDuration, maxDuration: TimeSpan.FromSeconds(1))
        );

        await using var overOffset = new MemoryStream(bytes);
        await Assert.ThrowsAsync<InvalidDataException>(() =>
            TerminalRecording.LoadAsync(overOffset, maxDuration: TimeSpan.FromMilliseconds(1500))
        );
    }

    [Fact]
    public async Task LoadAsync_PreCanceledToken_ThrowsWithoutReading()
    {
        await using var stream = new MemoryStream(Encoding.UTF8.GetBytes("{}"));
        using var cts = new CancellationTokenSource();
        cts.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => TerminalRecording.LoadAsync(stream, cancellationToken: cts.Token));
    }

    [Fact]
    public void RecordingData_IsCopiedAndValidated()
    {
        var bytes = Encoding.UTF8.GetBytes("hello");
        var recordingEvent = TerminalRecordingEvent.Output(TimeSpan.Zero, bytes);
        bytes[0] = (byte)'X';
        Assert.Equal("hello", Encoding.UTF8.GetString(recordingEvent.Data.Span));

        Assert.Throws<ArgumentOutOfRangeException>(() => TerminalRecordingEvent.Input(TimeSpan.FromTicks(-1), "a"u8));
        Assert.Throws<ArgumentException>(() => TerminalRecordingEvent.Output(TimeSpan.Zero, ReadOnlySpan<byte>.Empty));
        Assert.Throws<ArgumentException>(() => TerminalRecordingEvent.Resize(TimeSpan.Zero, 0, 24));

        var first = TerminalRecordingEvent.Output(TimeSpan.FromMilliseconds(5), "a"u8);
        var second = TerminalRecordingEvent.Output(TimeSpan.FromMilliseconds(4), "b"u8);
        Assert.Throws<ArgumentException>(() => new TerminalRecording("xterm", 80, 24, [first, second]));
        Assert.Throws<ArgumentOutOfRangeException>(() => new TerminalRecording("xterm", 80, 24, [first], TimeSpan.FromMilliseconds(4)));
        Assert.Throws<ArgumentException>(() => new TerminalRecording("xterm", 80, 24, [null!]));

        var recording = new TerminalRecording("xterm", 80, 24, [first]);
        Assert.Equal(TimeSpan.FromMilliseconds(5), recording.Duration);
    }
}
