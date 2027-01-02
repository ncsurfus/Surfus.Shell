using System.Text;
using Surfus.Shell.Messages;
using Surfus.Shell.Messages.Channel;

namespace Surfus.Shell.Tests;

internal enum FakeNetworkVendor
{
    CiscoIos,
    AristaEos,
    JuniperJunos,
}

/// <summary>
/// In-process network CLI simulator driven through an open SshChannel.
/// </summary>
internal sealed class FakeNetworkDevice
{
    private readonly SshChannel _channel;
    private readonly FakeNetworkVendor _vendor;
    private readonly object _gate = new();
    private readonly StringBuilder _line = new();
    private bool _awaitingPassword;
    private bool _configurationSubmode;

    public FakeNetworkDevice(SshChannel channel, FakeNetworkVendor vendor)
    {
        _channel = channel;
        _vendor = vendor;
        channel.Inbox.OnSend = OnSendAsync;
    }

    public string Hostname { get; init; } = "Router";
    public string? Supervisor { get; init; }
    public string Username { get; init; } = "admin";
    public string EnablePassword { get; init; } = "enable";
    public bool EchoCommands { get; init; } = true;
    public bool EchoPasswords { get; init; }
    public bool EchoPasswordsWithCrlf { get; init; }
    public bool RequiresEnablePassword { get; init; } = true;
    public bool RefuseEnable { get; init; }
    public bool RejectPaging { get; init; }
    public int? ChunkSize { get; init; }
    public int? EchoChunkSize { get; init; }
    public bool Privileged { get; set; }
    public bool Configuration { get; set; }

    public List<string> ReceivedCommands { get; } = new();
    public int PasswordAttempts { get; private set; }
    public Dictionary<string, string> Responses { get; } = new(StringComparer.Ordinal);
    public string? ResponseContext { get; set; }
    public Func<string, Task?>? HoldResponse { get; set; }

    public string CurrentPrompt
    {
        get
        {
            if (_vendor == FakeNetworkVendor.JuniperJunos)
                return Username + "@" + Hostname + (Configuration ? "#" : ">");

            var supervisor = string.IsNullOrEmpty(Supervisor) ? "" : $"({Supervisor})";
            if (Configuration)
                return Hostname + supervisor + (_configurationSubmode ? "(config-if)#" : "(config)#");

            return Hostname + supervisor + (Privileged ? "#" : ">");
        }
    }

    public void Greet() => Write("\r\n" + CurrentPrompt);

    private Task OnSendAsync(IClientMessage message, CancellationToken cancellationToken)
    {
        if (message is not ChannelData data)
            return Task.CompletedTask;

        var text = Encoding.UTF8.GetString(data.Data.Span);
        lock (_gate)
        {
            if (_awaitingPassword ? EchoPasswords : EchoCommands)
            {
                var echoText = _awaitingPassword && EchoPasswordsWithCrlf ? text.Replace("\n", "\r\n") : text;
                Write(echoText, _awaitingPassword ? EchoChunkSize : null);
            }

            _line.Append(text);
            while (TryTakeLine(out var command))
                StartResponse(command);
        }

        return Task.CompletedTask;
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
            PasswordAttempts++;
            if (command == EnablePassword)
            {
                Privileged = true;
                Write("\r\n" + CurrentPrompt);
            }
            else
            {
                Write("\r\n% Bad secrets\r\n\r\n" + CurrentPrompt);
            }
            return;
        }

        ReceivedCommands.Add(command);

        if (Responses.TryGetValue(command, out var response))
        {
            WriteResponse(response);
            return;
        }

        if (command.Length == 0)
        {
            Write("\r\n" + CurrentPrompt);
            return;
        }

        if (_vendor == FakeNetworkVendor.JuniperJunos)
            RespondJunos(command);
        else
            RespondCiscoStyle(command);
    }

    private void RespondCiscoStyle(string command)
    {
        if (command == "enable" && !Privileged)
        {
            if (RefuseEnable)
            {
                WriteResponse("% Unknown command");
                return;
            }

            if (RequiresEnablePassword)
            {
                Write("\r\nPassword: ");
                _awaitingPassword = true;
                return;
            }

            Privileged = true;
            Write("\r\n" + CurrentPrompt);
            return;
        }

        if (command == "disable" && Privileged)
        {
            Privileged = false;
            Configuration = false;
            _configurationSubmode = false;
            Write("\r\n" + CurrentPrompt);
            return;
        }

        if (command == "configure terminal" && Privileged)
        {
            Configuration = true;
            _configurationSubmode = false;
            Write("\r\nEnter configuration commands, one per line.  End with CNTL/Z.\r\n" + CurrentPrompt);
            return;
        }

        if (command == "end" && Configuration)
        {
            Configuration = false;
            _configurationSubmode = false;
            Write("\r\n" + CurrentPrompt);
            return;
        }

        if (command.StartsWith("interface ", StringComparison.Ordinal) && Configuration)
        {
            _configurationSubmode = true;
            Write("\r\n" + CurrentPrompt);
            return;
        }

        if (IsPagingCommand(command))
        {
            if (RejectPaging)
                WriteResponse("% Invalid input detected at '^' marker.");
            else
                Write("\r\n" + CurrentPrompt);
            return;
        }

        if (command == "show version")
        {
            WriteResponse(_vendor == FakeNetworkVendor.AristaEos ? "Arista EOS 4.30" : "Cisco IOS 15.1");
            return;
        }

        WriteResponse("% Unknown command: " + command);
    }

    private void RespondJunos(string command)
    {
        if (command == "configure" && !Configuration)
        {
            Configuration = true;
            Write("\r\n[edit]\r\n" + CurrentPrompt);
            return;
        }

        if (command == "exit configuration-mode" && Configuration)
        {
            Configuration = false;
            Write("\r\n" + CurrentPrompt);
            return;
        }

        if (IsPagingCommand(command))
        {
            if (RejectPaging)
                WriteResponse("error: paging command failed");
            else
                Write("\r\n" + CurrentPrompt);
            return;
        }

        if (command == "show version")
        {
            WriteResponse("Junos 23.2R1");
            return;
        }

        if (Configuration && command.StartsWith("set ", StringComparison.Ordinal))
        {
            Write("\r\n[edit]\r\n" + CurrentPrompt);
            return;
        }

        WriteResponse("syntax error, expecting <command>.");
    }

    private bool IsPagingCommand(string command)
    {
        if (_vendor == FakeNetworkVendor.JuniperJunos)
            return command == "set cli screen-length 0";

        return command is "terminal length 0" or "terminal pager 0";
    }

    private void WriteResponse(string response)
    {
        var suffix = response.EndsWith('\n') ? "" : "\r\n";
        var context = ResponseContext == null ? "" : ResponseContext + "\r\n";
        Write("\r\n" + response + suffix + context + CurrentPrompt);
    }

    private void Write(string text, int? chunkSizeOverride = null)
    {
        var bytes = Encoding.UTF8.GetBytes(text);
        var chunkSize = chunkSizeOverride ?? ChunkSize;
        if (chunkSize is not > 0)
        {
            _channel.Stdout.Push(TestMessageFactory.CreateChannelData(bytes, _channel.ClientId));
            return;
        }

        for (var offset = 0; offset < bytes.Length; offset += chunkSize.Value)
        {
            var length = Math.Min(chunkSize.Value, bytes.Length - offset);
            _channel.Stdout.Push(TestMessageFactory.CreateChannelData(bytes[offset..(offset + length)], _channel.ClientId));
        }
    }
}
