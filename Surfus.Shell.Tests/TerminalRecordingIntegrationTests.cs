using System.IO;
using System.Text;
using Surfus.Shell;

namespace Surfus.Shell.Tests;

[Collection("Integration")]
public class TerminalRecordingIntegrationTests
{
    private const string User = "testuser";
    private const string Pass = "testpass";

    private static CancellationToken Timeout(int seconds = 10) => new CancellationTokenSource(TimeSpan.FromSeconds(seconds)).Token;

    private static async Task<string> ReadUntilAsync(Stream stream, string marker, CancellationToken cancellationToken)
    {
        var output = new StringBuilder();
        var buffer = new byte[4096];
        while (!output.ToString().Contains(marker))
        {
            var read = await stream.ReadAsync(buffer, cancellationToken);
            if (read == 0)
            {
                break;
            }
            output.Append(Encoding.UTF8.GetString(buffer, 0, read));
        }
        return output.ToString();
    }

    [Fact]
    public async Task RecordSaveAndReplay_RealShellSession()
    {
        await using var server = await SshTestServer.StartAsync(shellMode: "echo");
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
        await client.ConnectAsync(Timeout());
        await client.AuthenticateAsync(User, Pass, Timeout());
        await using var terminal = await client.CreateTerminalAsync(Timeout());

        var clock = new SyntheticTimeProvider();
        using var recorder = terminal.StartRecording(new TerminalRecordingOptions { TimeProvider = clock, RecordInput = true });

        clock.Advance(TimeSpan.FromMilliseconds(10));
        var prompt = await ReadUntilAsync(terminal.StandardOutput, "$ ", Timeout());
        Assert.Contains("$ ", prompt);

        clock.Advance(TimeSpan.FromMilliseconds(20));
        var input = Encoding.UTF8.GetBytes("hello\n");
        await terminal.StandardInput.WriteAsync(input, 0, input.Length, Timeout());
        var echo = await ReadUntilAsync(terminal.StandardOutput, "hello", Timeout());
        Assert.Contains("hello", echo);

        clock.Advance(TimeSpan.FromMilliseconds(30));
        await terminal.SendWindowChangeAsync(120, 40, Timeout());
        var resized = await ReadUntilAsync(terminal.StandardOutput, "RESIZE:120x40", Timeout());
        Assert.Contains("RESIZE:120x40", resized);

        clock.Advance(TimeSpan.FromMilliseconds(40));
        var recording = recorder.Stop();

        Assert.Equal("xterm", recording.TerminalType);
        Assert.Equal(80u, recording.Columns);
        Assert.Equal(24u, recording.Rows);
        Assert.Equal(TimeSpan.FromMilliseconds(100), recording.Duration);
        Assert.False(recording.IsTruncated);
        Assert.Contains(recording.Events, item => item.Type == TerminalRecordingEventType.StandardOutput);
        Assert.Contains(recording.Events, item => item.Type == TerminalRecordingEventType.StandardInput);
        var resize = Assert.Single(recording.Events, item => item.Type == TerminalRecordingEventType.Resize);
        Assert.Equal(120u, resize.Columns);
        Assert.Equal(40u, resize.Rows);
        Assert.Equal(TimeSpan.FromMilliseconds(60), resize.Offset);
        Assert.True(recording.Events.Zip(recording.Events.Skip(1), (left, right) => left.Offset <= right.Offset).All(ordered => ordered));

        await using var saved = new MemoryStream();
        await recording.SaveAsync(saved);
        saved.Position = 0;
        var loaded = await TerminalRecording.LoadAsync(saved);

        await using var replayOutput = new MemoryStream();
        await new TerminalRecordingPlayer(loaded).PlayAsync(replayOutput);

        var expected = new MemoryStream();
        foreach (var recordingEvent in recording.Events)
        {
            if (recordingEvent.Type is TerminalRecordingEventType.StandardOutput or TerminalRecordingEventType.StandardError)
            {
                await expected.WriteAsync(recordingEvent.Data);
            }
        }
        Assert.Equal(expected.ToArray(), replayOutput.ToArray());
    }
}
