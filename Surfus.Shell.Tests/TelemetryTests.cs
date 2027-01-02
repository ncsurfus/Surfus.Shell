using System.Collections;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.IO;
using System.Reflection;
using Surfus.Shell.Authentication;
using Surfus.Shell.Diagnostics;
using Surfus.Shell.Exceptions;
using Surfus.Shell.Messages;

namespace Surfus.Shell.Tests;

[Collection("Telemetry")]
public class TelemetryTests
{
    private const string SourceName = "Surfus.Shell";
    private const string MeterName = "Surfus.Shell";
    private const string OperationsInstrument = "ssh.client.operations";
    private const string DurationInstrument = "ssh.client.operation.duration";
    private const string User = "testuser";
    private const string Pass = "testpass";

    private static readonly HashSet<string> AllowedTagKeys = ["ssh.operation", "ssh.outcome", "error.type", "ssh.auth.method"];
    private static readonly HashSet<string> AllowedOperations = ["connect", "authenticate", "command"];
    private static readonly HashSet<string> AllowedOutcomes = ["success", "failure", "cancelled"];
    private static readonly HashSet<string> AllowedErrorTypes =
    [
        "cancelled",
        "authentication_failed",
        "timeout",
        "disconnected",
        "protocol_error",
        "io_error",
        "ssh_error",
        "other",
    ];
    private static readonly HashSet<string> AllowedAuthMethods =
    [
        "password",
        "publickey",
        "keyboard-interactive",
        "agent",
        "multiple",
        "other",
    ];

    private static CancellationToken Timeout(int seconds = 10) => new CancellationTokenSource(TimeSpan.FromSeconds(seconds)).Token;

    [Fact]
    public async Task ConnectAuthenticateCommand_ShareCallerTrace_AndRecordMatchingMetrics()
    {
        using var collector = new TelemetryCollector();
        using var root = new Activity("caller-root").Start();

        await using var server = await SshTestServer.StartAsync();
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
        await client.ConnectAsync(Timeout());
        await client.AuthenticateAsync(User, Pass, Timeout());
        var result = await client.RunCommandAsync("printf trace-ok", Timeout());
        Assert.Equal("trace-ok", result.StandardOutput);
        root.Stop();

        var spans = collector.SpansForTrace(root.TraceId).OrderBy(span => span.StartTimeUtc).ToList();
        Assert.Equal(["ssh.connect", "ssh.authenticate", "ssh.command"], spans.Select(span => span.OperationName));

        foreach (var span in spans)
        {
            Assert.Equal(ActivityKind.Client, span.Kind);
            Assert.Equal(root.SpanId, span.ParentSpanId);
            Assert.Equal("success", span.Tags["ssh.outcome"]);
            Assert.Equal(span.OperationName["ssh.".Length..], span.Tags["ssh.operation"]);
            Assert.False(span.Tags.ContainsKey("error.type"));
            Assert.Equal(ActivityStatusCode.Ok, span.Status);
            Assert.True(string.IsNullOrEmpty(span.StatusDescription));
            Assert.Empty(span.Events);
            Assert.True(span.Duration > TimeSpan.Zero);
        }

        var authenticateSpan = spans.First(span => span.OperationName == "ssh.authenticate");
        Assert.Equal("password", authenticateSpan.Tags["ssh.auth.method"]);
        Assert.False(spans.First(span => span.OperationName == "ssh.connect").Tags.ContainsKey("ssh.auth.method"));
        Assert.False(spans.First(span => span.OperationName == "ssh.command").Tags.ContainsKey("ssh.auth.method"));

        var operationMetrics = collector.MeasurementsFor(OperationsInstrument);
        var durationMetrics = collector.MeasurementsFor(DurationInstrument);
        Assert.Equal(3, operationMetrics.Count);
        Assert.Equal(3, durationMetrics.Count);

        foreach (var span in spans)
        {
            var operation = span.Tags["ssh.operation"];
            var expectedTags = new Dictionary<string, object?>(span.Tags);
            var operationMetric = Assert.Single(operationMetrics, metric => Equals(metric.Tags["ssh.operation"], operation));
            var durationMetric = Assert.Single(durationMetrics, metric => Equals(metric.Tags["ssh.operation"], operation));
            Assert.Equal(1, operationMetric.Value);
            Assert.True(durationMetric.Value > 0);
            Assert.Equal("{operation}", operationMetric.Unit);
            Assert.Equal("s", durationMetric.Unit);
            AssertTagsEqual(expectedTags, operationMetric.Tags);
            AssertTagsEqual(expectedTags, durationMetric.Tags);
        }
    }

    [Fact]
    public async Task FailedAuthentication_ReportsCoherentFailure_WithoutSensitiveText()
    {
        using var collector = new TelemetryCollector();
        using var root = new Activity("caller-root").Start();

        const string secretPassword = "hunter2-secret-password";
        await using var server = await SshTestServer.StartAsync();
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
        await client.ConnectAsync(Timeout());
        var exception = await Assert.ThrowsAsync<SshInvalidCredentials>(() => client.AuthenticateAsync(User, secretPassword, Timeout()));
        root.Stop();

        var authenticateSpan = collector.SpansForTrace(root.TraceId).Single(span => span.OperationName == "ssh.authenticate");
        Assert.Equal("authenticate", authenticateSpan.Tags["ssh.operation"]);
        Assert.Equal("failure", authenticateSpan.Tags["ssh.outcome"]);
        Assert.Equal("authentication_failed", authenticateSpan.Tags["error.type"]);
        Assert.Equal("password", authenticateSpan.Tags["ssh.auth.method"]);
        Assert.Equal(ActivityStatusCode.Error, authenticateSpan.Status);
        Assert.True(string.IsNullOrEmpty(authenticateSpan.StatusDescription));
        Assert.Empty(authenticateSpan.Events);

        var sensitiveValues = new[] { User, secretPassword, "127.0.0.1", exception.Message };
        AssertNoSensitiveValues(collector, sensitiveValues);

        var operationMetric = Assert.Single(
            collector.MeasurementsFor(OperationsInstrument),
            metric => Equals(metric.Tags["ssh.operation"], "authenticate")
        );
        Assert.Equal(1, operationMetric.Value);
        Assert.Equal("failure", operationMetric.Tags["ssh.outcome"]);
        Assert.Equal("authentication_failed", operationMetric.Tags["error.type"]);
        var durationMetric = Assert.Single(
            collector.MeasurementsFor(DurationInstrument),
            metric => Equals(metric.Tags["ssh.operation"], "authenticate")
        );
        Assert.Equal("failure", durationMetric.Tags["ssh.outcome"]);
        Assert.Equal("authentication_failed", durationMetric.Tags["error.type"]);
    }

    [Fact]
    public async Task FailedConnect_RecordsBoundedErrorType_WithoutExceptionMessage()
    {
        using var collector = new TelemetryCollector();
        using var root = new Activity("caller-root").Start();

        const string rawExceptionMessage = "SENSITIVE_RAW_EXCEPTION_MARKER_72";
        await using var client = new SshClient(_ => throw new IOException(rawExceptionMessage)) { HostKeyCallback = TestHostKeys.AcceptAny };
        var exception = await Assert.ThrowsAsync<IOException>(() => client.ConnectAsync(Timeout()));
        Assert.Equal(rawExceptionMessage, exception.Message);
        root.Stop();

        var span = Assert.Single(collector.SpansForTrace(root.TraceId));
        Assert.Equal("ssh.connect", span.OperationName);
        Assert.Equal("connect", span.Tags["ssh.operation"]);
        Assert.Equal("failure", span.Tags["ssh.outcome"]);
        Assert.Equal("io_error", span.Tags["error.type"]);
        Assert.Equal(ActivityStatusCode.Error, span.Status);
        Assert.True(string.IsNullOrEmpty(span.StatusDescription));
        Assert.Empty(span.Events);
        AssertNoSensitiveValues(collector, [rawExceptionMessage]);

        var operationMetric = Assert.Single(collector.MeasurementsFor(OperationsInstrument));
        Assert.Equal(1, operationMetric.Value);
        Assert.Equal("connect", operationMetric.Tags["ssh.operation"]);
        Assert.Equal("failure", operationMetric.Tags["ssh.outcome"]);
        Assert.Equal("io_error", operationMetric.Tags["error.type"]);
        var durationMetric = Assert.Single(collector.MeasurementsFor(DurationInstrument));
        Assert.Equal("connect", durationMetric.Tags["ssh.operation"]);
        Assert.Equal("failure", durationMetric.Tags["ssh.outcome"]);
        Assert.Equal("io_error", durationMetric.Tags["error.type"]);
    }

    [Fact]
    public async Task CancelledConnect_ReportsCancelledOutcomeCoherently()
    {
        using var collector = new TelemetryCollector();
        using var root = new Activity("caller-root").Start();

        var stream = new FakeTransportStream(Array.Empty<byte>(), endOfStreamWhenDrained: false);
        await using var client = new SshClient(stream) { HostKeyCallback = TestHostKeys.AcceptAny };
        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(150));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => client.ConnectAsync(cts.Token));
        root.Stop();

        var span = Assert.Single(collector.SpansForTrace(root.TraceId));
        Assert.Equal("ssh.connect", span.OperationName);
        Assert.Equal("cancelled", span.Tags["ssh.outcome"]);
        Assert.Equal("cancelled", span.Tags["error.type"]);
        Assert.Equal(ActivityStatusCode.Error, span.Status);
        Assert.Empty(span.Events);

        var operationMetric = Assert.Single(collector.MeasurementsFor(OperationsInstrument));
        Assert.Equal(1, operationMetric.Value);
        Assert.Equal("cancelled", operationMetric.Tags["ssh.outcome"]);
        Assert.Equal("cancelled", operationMetric.Tags["error.type"]);
        var durationMetric = Assert.Single(collector.MeasurementsFor(DurationInstrument));
        Assert.Equal("cancelled", durationMetric.Tags["ssh.outcome"]);
        Assert.Equal("cancelled", durationMetric.Tags["error.type"]);
    }

    [Fact]
    public async Task CommandFailureAndCancellation_ReportDistinctCoherentOutcomes()
    {
        using var collector = new TelemetryCollector();
        using var root = new Activity("caller-root").Start();

        await using var server = await SshTestServer.StartAsync();
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
        await client.ConnectAsync(Timeout());
        await client.AuthenticateAsync(User, Pass, Timeout());

        var outputException = await Assert.ThrowsAsync<SshException>(() =>
            client
                .RunCommandAsync("printf '%0.sX' $(seq 1 2000); sleep 30", Timeout(15), maxOutputBytes: 100)
                .WaitAsync(TimeSpan.FromSeconds(5))
        );
        using var cancelCts = new CancellationTokenSource(TimeSpan.FromMilliseconds(200));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            client.RunCommandAsync("sleep 30", cancelCts.Token).WaitAsync(TimeSpan.FromSeconds(5))
        );
        root.Stop();

        var commandSpans = collector
            .SpansForTrace(root.TraceId)
            .Where(span => span.OperationName == "ssh.command")
            .OrderBy(span => span.StartTimeUtc)
            .ToList();
        Assert.Equal(2, commandSpans.Count);

        var failureSpan = commandSpans[0];
        Assert.Equal("failure", failureSpan.Tags["ssh.outcome"]);
        Assert.Equal("ssh_error", failureSpan.Tags["error.type"]);
        Assert.Equal(ActivityStatusCode.Error, failureSpan.Status);
        Assert.True(string.IsNullOrEmpty(failureSpan.StatusDescription));
        Assert.Empty(failureSpan.Events);

        var cancelledSpan = commandSpans[1];
        Assert.Equal("cancelled", cancelledSpan.Tags["ssh.outcome"]);
        Assert.Equal("cancelled", cancelledSpan.Tags["error.type"]);
        Assert.Equal(ActivityStatusCode.Error, cancelledSpan.Status);
        Assert.Empty(cancelledSpan.Events);

        AssertNoSensitiveValues(collector, [User, Pass, "127.0.0.1", outputException.Message, "printf", "sleep 30"]);

        var commandMetrics = collector
            .MeasurementsFor(OperationsInstrument)
            .Where(metric => Equals(metric.Tags["ssh.operation"], "command"))
            .ToList();
        Assert.Equal(2, commandMetrics.Count);
        Assert.Contains(
            commandMetrics,
            metric => Equals(metric.Tags["ssh.outcome"], "failure") && Equals(metric.Tags["error.type"], "ssh_error")
        );
        Assert.Contains(
            commandMetrics,
            metric => Equals(metric.Tags["ssh.outcome"], "cancelled") && Equals(metric.Tags["error.type"], "cancelled")
        );
        Assert.Equal(2, collector.MeasurementsFor(DurationInstrument).Count(metric => Equals(metric.Tags["ssh.operation"], "command")));
    }

    [Fact]
    public async Task Dimensions_AreBounded_AndDoNotVaryWithCommandText()
    {
        using var collector = new TelemetryCollector();
        using var root = new Activity("caller-root").Start();

        await using var server = await SshTestServer.StartAsync();
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
        await client.ConnectAsync(Timeout());
        await client.AuthenticateAsync(User, Pass, Timeout());
        await client.RunCommandAsync("printf SENSITIVE_COMMAND_A", Timeout());
        await client.RunCommandAsync("printf SENSITIVE_COMMAND_B", Timeout());
        root.Stop();

        var spans = collector.SpansForTrace(root.TraceId).ToList();
        var commandSpans = spans.Where(span => span.OperationName == "ssh.command").ToList();
        Assert.Equal(2, commandSpans.Count);
        Assert.Equal(commandSpans[0].Tags, commandSpans[1].Tags);

        foreach (var span in spans)
        {
            Assert.All(span.Tags.Keys, key => Assert.Contains(key, AllowedTagKeys));
            Assert.Contains(span.Tags["ssh.operation"]?.ToString() ?? "", AllowedOperations);
            Assert.Contains(span.Tags["ssh.outcome"]?.ToString() ?? "", AllowedOutcomes);
            Assert.Equal("ssh." + span.Tags["ssh.operation"], span.OperationName);
            if (span.Tags.TryGetValue("error.type", out var errorType))
            {
                Assert.Contains(errorType?.ToString() ?? "", AllowedErrorTypes);
            }
            if (span.Tags.TryGetValue("ssh.auth.method", out var authMethod))
            {
                Assert.Contains(authMethod?.ToString() ?? "", AllowedAuthMethods);
            }
        }

        var metrics = collector.MeasurementsFor(OperationsInstrument).Concat(collector.MeasurementsFor(DurationInstrument)).ToList();
        Assert.NotEmpty(metrics);
        foreach (var metric in metrics)
        {
            Assert.All(metric.Tags.Keys, key => Assert.Contains(key, AllowedTagKeys));
            Assert.Contains(metric.Tags["ssh.operation"]?.ToString() ?? "", AllowedOperations);
            Assert.Contains(metric.Tags["ssh.outcome"]?.ToString() ?? "", AllowedOutcomes);
            if (metric.Tags.TryGetValue("error.type", out var errorType))
            {
                Assert.Contains(errorType?.ToString() ?? "", AllowedErrorTypes);
            }
            if (metric.Tags.TryGetValue("ssh.auth.method", out var authMethod))
            {
                Assert.Contains(authMethod?.ToString() ?? "", AllowedAuthMethods);
            }
        }

        AssertNoSensitiveValues(collector, [User, Pass, "127.0.0.1", "SENSITIVE_COMMAND_A", "SENSITIVE_COMMAND_B"]);
    }

    [Fact]
    public void DisabledTelemetry_UsesNoOpFastPathWithoutAllocating()
    {
        using (var warmup = SshTelemetry.Start(SshOperation.Connect))
        {
            warmup.Succeed();
            warmup.Fail(new InvalidOperationException());
        }

        using (var probe = SshTelemetry.Start(SshOperation.Connect))
        {
            Assert.False(probe.IsEnabled);
        }

        var before = GC.GetAllocatedBytesForCurrentThread();
        for (var i = 0; i < 1000; i++)
        {
            using var scope = SshTelemetry.Start(SshOperation.Connect);
            scope.SetAuthMethod("password");
            scope.Succeed();
            scope.Fail("other");
        }
        var allocated = GC.GetAllocatedBytesForCurrentThread() - before;
        Assert.Equal(0, allocated);
    }

    [Fact]
    public void MetricsOnly_RecordsMetricsWithoutActivity()
    {
        using var collector = new TelemetryCollector(enableActivities: false, enableMetrics: true);

        using (var scope = SshTelemetry.Start(SshOperation.Authenticate, "password"))
        {
            Assert.True(scope.IsEnabled);
            scope.Succeed();
        }

        Assert.Empty(collector.AllSpans());
        var operationMetric = Assert.Single(collector.MeasurementsFor(OperationsInstrument));
        Assert.Equal(1, operationMetric.Value);
        Assert.Equal("authenticate", operationMetric.Tags["ssh.operation"]);
        Assert.Equal("success", operationMetric.Tags["ssh.outcome"]);
        Assert.Equal("password", operationMetric.Tags["ssh.auth.method"]);
        var durationMetric = Assert.Single(collector.MeasurementsFor(DurationInstrument));
        Assert.True(durationMetric.Value >= 0);
        Assert.Equal("password", durationMetric.Tags["ssh.auth.method"]);
    }

    [Fact]
    public void TraceOnly_RecordsActivityWithoutMetrics()
    {
        using var collector = new TelemetryCollector(enableActivities: true, enableMetrics: false);

        using (var scope = SshTelemetry.Start(SshOperation.Command))
        {
            Assert.True(scope.IsEnabled);
            scope.Succeed();
        }

        Assert.Empty(collector.MeasurementsFor(OperationsInstrument));
        Assert.Empty(collector.MeasurementsFor(DurationInstrument));
        var span = Assert.Single(collector.AllSpans());
        Assert.Equal("ssh.command", span.OperationName);
        Assert.Equal("command", span.Tags["ssh.operation"]);
        Assert.Equal("success", span.Tags["ssh.outcome"]);
        Assert.Equal(ActivityStatusCode.Ok, span.Status);
    }

    [Fact]
    public async Task ListAuthentication_DoesNotReadCallerCollectionBeforeGuards_AndUsesValidatedSnapshot()
    {
        using var collector = new TelemetryCollector();
        using var root = new Activity("caller-root").Start();
        await using var server = await SshTestServer.StartAsync();
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };

        var blocked = new TrackingAuthMethodList([new PasswordAuth(Pass)]);
        await Assert.ThrowsAsync<SshException>(() => client.AuthenticateAsync(User, blocked, Timeout()));
        Assert.Equal(0, blocked.CountReads);
        Assert.Equal(0, blocked.IndexReads);

        await client.ConnectAsync(Timeout());
        var methods = new TrackingAuthMethodList([new PasswordAuth("wrong"), new PasswordAuth(Pass)]);
        await client.AuthenticateAsync(User, methods, Timeout());
        Assert.Equal(1, methods.CountReads);
        Assert.Equal(2, methods.IndexReads);
        Assert.True(client.IsConnected);
        root.Stop();

        var authenticateSpan = Assert.Single(
            collector.SpansForTrace(root.TraceId),
            span => span.OperationName == "ssh.authenticate" && Equals(span.Tags["ssh.outcome"], "success")
        );
        Assert.Equal("multiple", authenticateSpan.Tags["ssh.auth.method"]);
    }

    [Fact]
    public async Task DisabledTelemetry_ListAuthenticationReadsCollectionOnceAndSucceeds()
    {
        await using var server = await SshTestServer.StartAsync();
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
        await client.ConnectAsync(Timeout());
        var methods = new TrackingAuthMethodList([new PasswordAuth(Pass)]);

        await client.AuthenticateAsync(User, methods, Timeout());

        Assert.Equal(1, methods.CountReads);
        Assert.Equal(1, methods.IndexReads);
        Assert.True(client.IsConnected);
        var result = await client.RunCommandAsync("printf disabled-call-site", Timeout());
        Assert.Equal("disabled-call-site", result.StandardOutput);
    }

    [Fact]
    public void SlowActivityStarted_KeepsSpanAndHistogramDurationBoundaryCoherent()
    {
        using var collector = new TelemetryCollector(activityStarted: _ => Thread.Sleep(250));

        using (var scope = SshTelemetry.Start(SshOperation.Connect))
        {
            Assert.True(scope.IsEnabled);
            scope.Succeed();
        }

        var span = Assert.Single(collector.AllSpans());
        var histogram = Assert.Single(collector.MeasurementsFor(DurationInstrument));
        Assert.True(span.Duration >= TimeSpan.FromMilliseconds(200), $"span duration was {span.Duration.TotalMilliseconds}ms");
        Assert.True(histogram.Value >= 0.2, $"histogram duration was {histogram.Value}s");
        Assert.Equal(span.Duration.TotalSeconds, histogram.Value);
    }

    [Fact]
    public async Task CurrentChangedHandlerFailure_DoesNotSkipWorkerActionOrAmbientRestoration()
    {
        using var root = new Activity("caller-root").Start();
        var changes = 0;
        EventHandler<ActivityChangedEventArgs> handler = (_, _) =>
        {
            Interlocked.Increment(ref changes);
            throw new InvalidOperationException("synthetic current-changed failure");
        };
        Activity.CurrentChanged += handler;
        try
        {
            int result;
            using (SshTelemetry.WithoutActivity(null))
            {
                Assert.Null(Activity.Current);
                result = 42;
            }
            Assert.Equal(42, result);
            Assert.Same(root, Activity.Current);

            var actionRan = false;
            Action action = () =>
            {
                using (SshTelemetry.WithoutActivity(null))
                {
                    actionRan = true;
                    throw new InvalidOperationException("worker failure");
                }
            };
            var exception = Assert.Throws<InvalidOperationException>(action);
            Assert.True(actionRan);
            Assert.Equal("worker failure", exception.Message);
            Assert.Same(root, Activity.Current);
            Assert.True(changes >= 4);
        }
        finally
        {
            Activity.CurrentChanged -= handler;
        }
    }

    [Fact]
    public async Task CurrentChangedHandlerFailure_DoesNotFailAuthenticationOrSkipKeepAlive()
    {
        using var collector = new TelemetryCollector();
        using var root = new Activity("caller-root").Start();
        await using var server = await SshTestServer.StartAsync();
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port)
        {
            HostKeyCallback = server.HostKeyVerifier,
            KeepAlive = new KeepAliveOptions(TimeSpan.FromMilliseconds(50), 2),
        };
        await client.ConnectAsync(Timeout());

        var workerTransitions = 0;
        EventHandler<ActivityChangedEventArgs> handler = (_, args) =>
        {
            if (ReferenceEquals(args.Current, root) && args.Previous?.OperationName == "ssh.authenticate")
            {
                Interlocked.Increment(ref workerTransitions);
                throw new InvalidOperationException("synthetic current-changed failure");
            }
        };
        Activity.CurrentChanged += handler;
        try
        {
            await client.AuthenticateAsync(User, Pass, Timeout());
            Assert.True(client.IsConnected);
            Assert.True(workerTransitions >= 1);
            Assert.Same(root, Activity.Current);

            var result = await client.RunCommandAsync("printf current-changed-ok", Timeout());
            Assert.Equal("current-changed-ok", result.StandardOutput);
            Assert.True(await server.WaitForKeepAliveCountAsync(1, TimeSpan.FromSeconds(3)));
            Assert.Same(root, Activity.Current);
        }
        finally
        {
            Activity.CurrentChanged -= handler;
        }
    }

    [Fact]
    public async Task ThrowingActivityStartedListener_CleansUpOwnActivityAndPreservesOperationResults()
    {
        var started = new ConcurrentQueue<Activity>();
        using var listener = new ActivityListener
        {
            ShouldListenTo = source => source.Name == SourceName,
            Sample = (ref ActivityCreationOptions<ActivityContext> _) => ActivitySamplingResult.AllDataAndRecorded,
            ActivityStarted = activity =>
            {
                started.Enqueue(activity);
                throw new InvalidOperationException("synthetic started failure");
            },
        };
        ActivitySource.AddActivityListener(listener);
        using var root = new Activity("caller-root").Start();

        await using var server = await SshTestServer.StartAsync();
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
        await client.ConnectAsync(Timeout());
        await client.AuthenticateAsync(User, Pass, Timeout());
        var result = await client.RunCommandAsync("printf listener-started-ok", Timeout());
        Assert.Equal("listener-started-ok", result.StandardOutput);
        Assert.True(client.IsConnected);
        Assert.Same(root, Activity.Current);
        Assert.NotEmpty(started);
        Assert.All(started, activity => Assert.True(activity.IsStopped));

        var countBeforeFailure = started.Count;
        await using var failingClient = new SshClient(_ => throw new IOException("original started failure")) { HostKeyCallback = TestHostKeys.AcceptAny };
        var exception = await Assert.ThrowsAsync<IOException>(() => failingClient.ConnectAsync(Timeout()));
        Assert.Equal("original started failure", exception.Message);
        Assert.Same(root, Activity.Current);
        Assert.True(started.Count > countBeforeFailure);
        Assert.All(started.Skip(countBeforeFailure), activity => Assert.True(activity.IsStopped));
    }

    [Fact]
    public void ThrowingActivityStartedListener_OnlyDisposesOwnActivityAndRestoresAmbientContext()
    {
        var started = new List<Activity>();
        Activity? foreign = null;
        using var listener = new ActivityListener
        {
            ShouldListenTo = source => source.Name == SourceName,
            Sample = (ref ActivityCreationOptions<ActivityContext> _) => ActivitySamplingResult.AllDataAndRecorded,
            ActivityStarted = activity =>
            {
                lock (started)
                {
                    started.Add(activity);
                }
                foreign = new Activity("foreign-activity").Start();
                throw new InvalidOperationException("synthetic started failure");
            },
        };
        ActivitySource.AddActivityListener(listener);
        using var root = new Activity("caller-root").Start();
        try
        {
            using var scope = SshTelemetry.Start(SshOperation.Connect);
            Assert.False(scope.IsEnabled);
            Assert.Same(root, Activity.Current);
            var own = Assert.Single(started);
            Assert.True(own.IsStopped);
            Assert.NotNull(foreign);
            Assert.False(foreign!.IsStopped);
        }
        finally
        {
            foreign?.Stop();
        }
    }

    [Fact]
    public void ActivityPublicationListenerFailure_IsBoundedAndDoesNotRetry()
    {
        try
        {
            SshTelemetry.ResetForTests();
            var armed = false;
            var shouldListenCalls = 0;
            using var listener = new ActivityListener
            {
                ShouldListenTo = source =>
                {
                    if (armed && source.Name == SourceName)
                    {
                        Interlocked.Increment(ref shouldListenCalls);
                        throw new InvalidOperationException("synthetic activity publication failure");
                    }
                    return source.Name == SourceName;
                },
            };
            ActivitySource.AddActivityListener(listener);
            armed = true;

            using (var first = SshTelemetry.Start(SshOperation.Connect))
            {
                Assert.False(first.IsEnabled);
                first.Fail(new InvalidOperationException("ignored"));
            }
            using (var second = SshTelemetry.Start(SshOperation.Connect))
            {
                Assert.False(second.IsEnabled);
            }
            Assert.Equal(1, shouldListenCalls);
        }
        finally
        {
            SshTelemetry.ResetForTests();
        }
    }

    [Fact]
    public void InstrumentPublicationListenerFailure_AttemptsEachInstrumentOnce()
    {
        try
        {
            SshTelemetry.ResetForTests();
            var armed = false;
            var operationPublications = 0;
            var durationPublications = 0;
            using var listener = new MeterListener
            {
                InstrumentPublished = (instrument, _) =>
                {
                    if (armed && instrument.Meter.Name == MeterName)
                    {
                        if (instrument.Name == OperationsInstrument)
                        {
                            Interlocked.Increment(ref operationPublications);
                            throw new InvalidOperationException("synthetic instrument publication failure");
                        }
                        if (instrument.Name == DurationInstrument)
                        {
                            Interlocked.Increment(ref durationPublications);
                            throw new InvalidOperationException("synthetic instrument publication failure");
                        }
                    }
                },
            };
            listener.Start();
            armed = true;

            using (var first = SshTelemetry.Start(SshOperation.Connect))
            {
                Assert.False(first.IsEnabled);
                first.Succeed();
            }
            using (var second = SshTelemetry.Start(SshOperation.Connect))
            {
                Assert.False(second.IsEnabled);
            }
            Assert.Equal(1, operationPublications);
            Assert.Equal(1, durationPublications);
        }
        finally
        {
            SshTelemetry.ResetForTests();
        }
    }

    [Fact]
    public void ThrowingCounterPublicationListener_DoesNotBlockHealthyListenerFromReceivingDurations()
    {
        try
        {
            SshTelemetry.ResetForTests();
            var armed = false;
            var counterPublications = 0;
            using var throwingListener = new MeterListener
            {
                InstrumentPublished = (instrument, _) =>
                {
                    if (armed && instrument.Meter.Name == MeterName && instrument.Name == OperationsInstrument)
                    {
                        Interlocked.Increment(ref counterPublications);
                        throw new InvalidOperationException("synthetic counter publication failure");
                    }
                },
            };
            throwingListener.Start();
            using var healthyListener = new TelemetryCollector(enableActivities: false);
            armed = true;

            using (var scope = SshTelemetry.Start(SshOperation.Connect))
            {
                scope.Succeed();
            }

            Assert.Equal(1, counterPublications);
            var duration = Assert.Single(healthyListener.MeasurementsFor(DurationInstrument));
            Assert.Equal("connect", duration.Tags["ssh.operation"]);
            Assert.Equal("success", duration.Tags["ssh.outcome"]);
            Assert.True(duration.Value >= 0);
        }
        finally
        {
            SshTelemetry.ResetForTests();
        }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ListAuthentication_DoesNotRetainCredentialBearingMethodReferences(bool telemetryEnabled)
    {
        const string dummyUser = "synthetic-user";
        const string dummyPassword = "synthetic-dummy-secret";
        const string dummyWrongPassword = "synthetic-wrong-dummy";
        using var collector = telemetryEnabled ? new TelemetryCollector() : null;
        await using var server = await SshTestServer.StartAsync(user: dummyUser, pass: dummyPassword);
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
        await client.ConnectAsync(Timeout());
        var wrongMethod = new PasswordAuth(dummyWrongPassword);
        var correctMethod = new PasswordAuth(dummyPassword);
        var methods = new TrackingAuthMethodList([wrongMethod, correctMethod]);

        await client.AuthenticateAsync(dummyUser, methods, Timeout());

        Assert.True(client.IsConnected);
        Assert.Equal(1, methods.CountReads);
        Assert.Equal(2, methods.IndexReads);
        var auth = typeof(SshClient).GetField("_authentication", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(client);
        Assert.NotNull(auth);
        Assert.Null(auth!.GetType().GetProperty("ValidatedMethodSnapshot", BindingFlags.NonPublic | BindingFlags.Instance));
        AssertNoAuthMethodReferences(auth, wrongMethod);
        AssertNoAuthMethodReferences(auth, correctMethod);
        var category = auth.GetType().GetProperty("ValidatedAuthMethodCategory", BindingFlags.NonPublic | BindingFlags.Instance);
        if (category != null)
        {
            Assert.Null(category.GetValue(auth));
        }
        var capture = auth.GetType().GetProperty("CaptureAuthCategory", BindingFlags.NonPublic | BindingFlags.Instance);
        if (capture != null)
        {
            Assert.False((bool)capture.GetValue(auth)!);
        }
        foreach (var field in typeof(SshTelemetry).GetFields(BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic))
        {
            AssertNoAuthMethodReferences(field.GetValue(null), wrongMethod, $"SshTelemetry.{field.Name}");
            AssertNoAuthMethodReferences(field.GetValue(null), correctMethod, $"SshTelemetry.{field.Name}");
        }
    }

    [Fact]
    public void ReentrantTelemetryDuringActivityPublication_SkipsInitializationWithoutRecursing()
    {
        try
        {
            SshTelemetry.ResetForTests();
            var armed = false;
            var shouldListenCalls = 0;
            var reentrantScopes = 0;
            var reentrantEnabled = 0;
            using var listener = new ActivityListener
            {
                ShouldListenTo = source =>
                {
                    if (!armed || source.Name != SourceName)
                    {
                        return false;
                    }
                    Interlocked.Increment(ref shouldListenCalls);
                    using var nested = SshTelemetry.Start(SshOperation.Connect);
                    Interlocked.Increment(ref reentrantScopes);
                    if (nested.IsEnabled)
                    {
                        Interlocked.Increment(ref reentrantEnabled);
                    }
                    return true;
                },
                Sample = (ref ActivityCreationOptions<ActivityContext> _) => ActivitySamplingResult.AllDataAndRecorded,
            };
            ActivitySource.AddActivityListener(listener);
            armed = true;

            using var scope = SshTelemetry.Start(SshOperation.Connect);
            Assert.True(scope.IsEnabled);
            Assert.Equal(1, shouldListenCalls);
            Assert.Equal(1, reentrantScopes);
            Assert.Equal(0, reentrantEnabled);
        }
        finally
        {
            SshTelemetry.ResetForTests();
        }
    }

    [Fact]
    public void ReentrantTelemetryDuringInstrumentPublication_SkipsInitializationWithoutRecursing()
    {
        try
        {
            SshTelemetry.ResetForTests();
            var armed = false;
            var published = 0;
            var reentrantScopes = 0;
            var reentrantEnabled = 0;
            var operationMeasurements = 0;
            var durationMeasurements = 0;
            using var listener = new MeterListener
            {
                InstrumentPublished = (instrument, meterListener) =>
                {
                    if (
                        !armed
                        || instrument.Meter.Name != MeterName
                        || (instrument.Name != OperationsInstrument && instrument.Name != DurationInstrument)
                    )
                    {
                        return;
                    }
                    Interlocked.Increment(ref published);
                    meterListener.EnableMeasurementEvents(instrument);
                    using var nested = SshTelemetry.Start(SshOperation.Connect);
                    Interlocked.Increment(ref reentrantScopes);
                    if (nested.IsEnabled)
                    {
                        Interlocked.Increment(ref reentrantEnabled);
                    }
                },
            };
            listener.SetMeasurementEventCallback<long>(
                (instrument, value, tags, state) => Interlocked.Increment(ref operationMeasurements)
            );
            listener.SetMeasurementEventCallback<double>(
                (instrument, value, tags, state) => Interlocked.Increment(ref durationMeasurements)
            );
            listener.Start();
            armed = true;

            using (var scope = SshTelemetry.Start(SshOperation.Authenticate, "password"))
            {
                Assert.True(scope.IsEnabled);
                scope.Succeed();
            }
            Assert.Equal(2, published);
            Assert.Equal(2, reentrantScopes);
            Assert.Equal(0, reentrantEnabled);
            Assert.Equal(1, operationMeasurements);
            Assert.Equal(1, durationMeasurements);
        }
        finally
        {
            SshTelemetry.ResetForTests();
        }
    }

    [Fact]
    public async Task ThrowingActivityStartListener_DoesNotChangeOperationResults()
    {
        using var listener = new ActivityListener
        {
            ShouldListenTo = source => source.Name == SourceName,
            Sample = (ref ActivityCreationOptions<ActivityContext> _) => throw new InvalidOperationException("synthetic sample failure"),
        };
        ActivitySource.AddActivityListener(listener);

        await using var server = await SshTestServer.StartAsync();
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
        await client.ConnectAsync(Timeout());
        await client.AuthenticateAsync(User, Pass, Timeout());
        var result = await client.RunCommandAsync("printf listener-start-ok", Timeout());
        Assert.Equal("listener-start-ok", result.StandardOutput);
        Assert.True(client.IsConnected);

        await using var failingClient = new SshClient(_ => throw new IOException("original connect failure")) { HostKeyCallback = TestHostKeys.AcceptAny };
        var exception = await Assert.ThrowsAsync<IOException>(() => failingClient.ConnectAsync(Timeout()));
        Assert.Equal("original connect failure", exception.Message);
    }

    [Fact]
    public void ThrowingActivityShouldListenListener_DoesNotBreakStart()
    {
        var armed = false;
        using var listener = new ActivityListener
        {
            ShouldListenTo = source =>
            {
                if (armed)
                {
                    throw new InvalidOperationException("synthetic should-listen failure");
                }
                return source.Name == SourceName;
            },
            Sample = (ref ActivityCreationOptions<ActivityContext> _) => ActivitySamplingResult.AllDataAndRecorded,
        };
        ActivitySource.AddActivityListener(listener);
        armed = true;

        using var scope = SshTelemetry.Start(SshOperation.Connect);
        scope.Succeed();
        scope.Fail(new InvalidOperationException("ignored operation failure"));
    }

    [Fact]
    public async Task ThrowingActivityStopListener_PreservesOriginalErrorsAndConnectionState()
    {
        using var listener = new ActivityListener
        {
            ShouldListenTo = source => source.Name == SourceName,
            Sample = (ref ActivityCreationOptions<ActivityContext> _) => ActivitySamplingResult.AllDataAndRecorded,
            ActivityStopped = _ => throw new InvalidOperationException("synthetic stop failure"),
        };
        ActivitySource.AddActivityListener(listener);

        await using var server = await SshTestServer.StartAsync();
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
        await client.ConnectAsync(Timeout());
        var original = await Assert.ThrowsAsync<SshInvalidCredentials>(() => client.AuthenticateAsync(User, "wrong", Timeout()));
        Assert.Equal("The credentials were rejected.", original.Message);

        await client.AuthenticateAsync(User, Pass, Timeout());
        var result = await client.RunCommandAsync("printf listener-stop-ok", Timeout());
        Assert.Equal("listener-stop-ok", result.StandardOutput);
        Assert.True(client.IsConnected);
    }

    [Fact]
    public async Task ThrowingMeterMeasurementListener_DoesNotChangeResultsOrSkipMeasurements()
    {
        var operationMeasurements = 0;
        var durationMeasurements = 0;
        using var listener = new MeterListener
        {
            InstrumentPublished = (instrument, meterListener) =>
            {
                if (
                    instrument.Meter.Name == MeterName
                    && (instrument.Name == OperationsInstrument || instrument.Name == DurationInstrument)
                )
                {
                    meterListener.EnableMeasurementEvents(instrument);
                }
            },
        };
        listener.SetMeasurementEventCallback<long>(
            (_, _, _, _) =>
            {
                Interlocked.Increment(ref operationMeasurements);
                throw new InvalidOperationException("synthetic long measurement failure");
            }
        );
        listener.SetMeasurementEventCallback<double>(
            (_, _, _, _) =>
            {
                Interlocked.Increment(ref durationMeasurements);
                throw new InvalidOperationException("synthetic double measurement failure");
            }
        );
        listener.Start();

        await using var server = await SshTestServer.StartAsync();
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
        await client.ConnectAsync(Timeout());
        var original = await Assert.ThrowsAsync<SshInvalidCredentials>(() => client.AuthenticateAsync(User, "wrong", Timeout()));
        Assert.Equal("The credentials were rejected.", original.Message);

        await client.AuthenticateAsync(User, Pass, Timeout());
        var result = await client.RunCommandAsync("printf listener-meter-ok", Timeout());
        Assert.Equal("listener-meter-ok", result.StandardOutput);
        Assert.True(client.IsConnected);
        Assert.True(operationMeasurements > 0);
        Assert.True(durationMeasurements > 0);
    }

    [Fact]
    public async Task FailedConnectTiming_AlignsSpanAndHistogram_WhenCleanupIsSlow()
    {
        using var collector = new TelemetryCollector();
        using var root = new Activity("caller-root").Start();
        var stream = new SlowDisposeFailureStream();
        await using var client = new SshClient(stream) { HostKeyCallback = TestHostKeys.AcceptAny };

        var stopwatch = Stopwatch.StartNew();
        await Assert.ThrowsAsync<IOException>(() => client.ConnectAsync(Timeout()));
        stopwatch.Stop();
        root.Stop();

        Assert.True(stopwatch.Elapsed >= TimeSpan.FromMilliseconds(250));
        var span = Assert.Single(collector.SpansForTrace(root.TraceId));
        var durationMetric = Assert.Single(collector.MeasurementsFor(DurationInstrument));
        Assert.True(span.Duration < TimeSpan.FromMilliseconds(200), $"span duration was {span.Duration.TotalMilliseconds}ms");
        Assert.True(durationMetric.Value < 0.2, $"histogram duration was {durationMetric.Value}s");
        Assert.True(
            Math.Abs(span.Duration.TotalSeconds - durationMetric.Value) < 0.1,
            $"span {span.Duration.TotalSeconds}s vs histogram {durationMetric.Value}s"
        );
    }

    [Fact]
    public async Task PersistentWorkers_DoNotInheritConnectActivity_AndPreserveCallerContext()
    {
        using var collector = new TelemetryCollector();
        using var root = new Activity("caller-root").Start();
        var marker = new AsyncLocal<string?> { Value = "caller-context" };
        Activity? hostKeyActivity = null;
        string? hostKeyMarker = null;

        await using var server = await SshTestServer.StartAsync();
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port)
        {
            HostKeyCallback = (_, _) =>
            {
                hostKeyActivity = Activity.Current;
                hostKeyMarker = marker.Value;
                return Task.FromResult(true);
            },
        };
        await client.ConnectAsync(Timeout());
        Assert.Same(root, Activity.Current);

        var probe = new ContextProbeHandler(marker);
        using var registration = client.RegisterMessageHandler(probe);
        await client.AuthenticateAsync(User, Pass, Timeout());
        var result = await client.RunCommandAsync("printf context-probe", Timeout());
        Assert.Equal("context-probe", result.StandardOutput);
        root.Stop();

        Assert.Same(root, hostKeyActivity);
        Assert.Equal("caller-context", hostKeyMarker);
        var (readLoopActivity, readLoopMarker) = await probe.Observed.WaitAsync(Timeout());
        Assert.Same(root, readLoopActivity);
        Assert.Equal("caller-context", readLoopMarker);
        Assert.NotEmpty(collector.AllSpans());
    }

    private static void AssertNoAuthMethodReferences(object? root, object sentinel, string? location = null)
    {
        var seen = new HashSet<object>(ReferenceEqualityComparer.Instance);
        Assert.False(
            ContainsAuthMethodReference(root, sentinel, seen, 0),
            $"{location ?? root?.GetType().Name ?? "null"} retains the credential-bearing auth method."
        );
    }

    private static bool ContainsAuthMethodReference(object? value, object sentinel, HashSet<object> seen, int depth)
    {
        if (value == null)
        {
            return false;
        }
        if (ReferenceEquals(value, sentinel) || value is IAuthMethod)
        {
            return true;
        }
        if (depth >= 4)
        {
            return false;
        }
        var type = value.GetType();
        if (value is string || type.IsPrimitive || type.IsEnum || value is Delegate)
        {
            return false;
        }
        if (value is IEnumerable enumerable && value is not IDictionary)
        {
            foreach (var item in enumerable)
            {
                if (ContainsAuthMethodReference(item, sentinel, seen, depth + 1))
                {
                    return true;
                }
            }
        }
        if (!seen.Add(value))
        {
            return false;
        }
        if (type.Assembly != typeof(SshClient).Assembly)
        {
            return false;
        }
        for (var current = type; current != null && current != typeof(object); current = current.BaseType)
        {
            foreach (var field in current.GetFields(BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic))
            {
                if (ContainsAuthMethodReference(field.GetValue(value), sentinel, seen, depth + 1))
                {
                    return true;
                }
            }
        }
        return false;
    }

    private static void AssertTagsEqual(IReadOnlyDictionary<string, object?> expected, IReadOnlyDictionary<string, object?> actual)
    {
        Assert.Equal(expected.Count, actual.Count);
        foreach (var tag in expected)
        {
            Assert.True(actual.TryGetValue(tag.Key, out var actualValue), $"Missing tag {tag.Key}");
            Assert.Equal(tag.Value, actualValue);
        }
    }

    private static void AssertNoSensitiveValues(TelemetryCollector collector, IEnumerable<string> sensitiveValues)
    {
        var values = sensitiveValues.Where(value => !string.IsNullOrEmpty(value)).ToList();
        foreach (var span in collector.AllSpans())
        {
            var textValues = new List<string?> { span.OperationName, span.DisplayName, span.StatusDescription };
            textValues.AddRange(span.Tags.Keys);
            textValues.AddRange(span.Tags.Values.Select(value => value?.ToString()));
            foreach (var text in textValues.Where(text => text != null))
            {
                foreach (var sensitive in values)
                {
                    Assert.DoesNotContain(sensitive, text, StringComparison.Ordinal);
                }
            }
        }

        foreach (var metric in collector.AllMeasurements())
        {
            foreach (var tag in metric.Tags)
            {
                foreach (var sensitive in values)
                {
                    Assert.DoesNotContain(sensitive, tag.Key, StringComparison.Ordinal);
                    Assert.DoesNotContain(sensitive, tag.Value?.ToString() ?? string.Empty, StringComparison.Ordinal);
                }
            }
        }
    }

    private sealed class TrackingAuthMethodList : IReadOnlyList<IAuthMethod>
    {
        private readonly IAuthMethod[] _items;

        public TrackingAuthMethodList(IAuthMethod[] items) => _items = items;

        public int CountReads { get; private set; }
        public int IndexReads { get; private set; }

        public int Count
        {
            get
            {
                CountReads++;
                return _items.Length;
            }
        }

        public IAuthMethod this[int index]
        {
            get
            {
                IndexReads++;
                return _items[index];
            }
        }

        public IEnumerator<IAuthMethod> GetEnumerator() => throw new NotSupportedException("Caller collection must not be enumerated.");

        IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();
    }

    private sealed class SlowDisposeFailureStream : Stream
    {
        private int _disposed;

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException();
        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            ValueTask.FromException<int>(new IOException("connect failed immediately"));

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) =>
            ValueTask.CompletedTask;

        public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;

        public override void Flush() { }

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) { }

        protected override void Dispose(bool disposing)
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 0)
            {
                Thread.Sleep(300);
            }
            base.Dispose(disposing);
        }
    }

    private sealed class ContextProbeHandler : IMessageHandler
    {
        private readonly AsyncLocal<string?> _marker;
        private readonly TaskCompletionSource<(Activity? Activity, string? Marker)> _observed = new(
            TaskCreationOptions.RunContinuationsAsynchronously
        );

        public ContextProbeHandler(AsyncLocal<string?> marker) => _marker = marker;

        public Task<(Activity? Activity, string? Marker)> Observed => _observed.Task;

        public Func<IClientMessage, CancellationToken, Task> OnSend
        {
            set { }
        }

        public ValueTask<bool> ProcessMessageAsync(MessageEvent messageEvent)
        {
            _observed.TrySetResult((Activity.Current, _marker.Value));
            return ValueTask.FromResult(false);
        }

        public void OnError(Exception error) { }
    }

    private sealed record SpanSnapshot(
        string OperationName,
        string DisplayName,
        ActivityKind Kind,
        ActivityTraceId TraceId,
        ActivitySpanId ParentSpanId,
        DateTime StartTimeUtc,
        TimeSpan Duration,
        IReadOnlyDictionary<string, object?> Tags,
        ActivityStatusCode Status,
        string? StatusDescription,
        IReadOnlyList<ActivityEvent> Events
    );

    private sealed record MeasurementSnapshot(string Instrument, double Value, string? Unit, IReadOnlyDictionary<string, object?> Tags);

    private sealed class TelemetryCollector : IDisposable
    {
        private readonly ActivityListener? _activityListener;
        private readonly MeterListener? _meterListener;
        private readonly ConcurrentQueue<SpanSnapshot> _spans = new();
        private readonly ConcurrentQueue<MeasurementSnapshot> _measurements = new();

        public TelemetryCollector(bool enableActivities = true, bool enableMetrics = true, Action<Activity>? activityStarted = null)
        {
            if (enableActivities)
            {
                _activityListener = new ActivityListener
                {
                    ShouldListenTo = source => source.Name == SourceName,
                    Sample = (ref ActivityCreationOptions<ActivityContext> _) => ActivitySamplingResult.AllDataAndRecorded,
                    ActivityStarted = activity => activityStarted?.Invoke(activity),
                    ActivityStopped = activity =>
                        _spans.Enqueue(
                            new SpanSnapshot(
                                activity.OperationName,
                                activity.DisplayName,
                                activity.Kind,
                                activity.TraceId,
                                activity.ParentSpanId,
                                activity.StartTimeUtc,
                                activity.Duration,
                                activity.TagObjects.ToDictionary(tag => tag.Key, tag => tag.Value),
                                activity.Status,
                                activity.StatusDescription,
                                activity.Events.ToList()
                            )
                        ),
                };
                ActivitySource.AddActivityListener(_activityListener);
            }

            if (enableMetrics)
            {
                _meterListener = new MeterListener
                {
                    InstrumentPublished = (instrument, listener) =>
                    {
                        if (
                            instrument.Meter.Name == MeterName
                            && (instrument.Name == OperationsInstrument || instrument.Name == DurationInstrument)
                        )
                        {
                            listener.EnableMeasurementEvents(instrument);
                        }
                    },
                };
                _meterListener.SetMeasurementEventCallback<long>((instrument, value, tags, _) => Record(instrument, value, tags));
                _meterListener.SetMeasurementEventCallback<double>((instrument, value, tags, _) => Record(instrument, value, tags));
                _meterListener.Start();
            }
        }

        public IReadOnlyList<SpanSnapshot> SpansForTrace(ActivityTraceId traceId) => _spans.Where(span => span.TraceId == traceId).ToList();

        public IReadOnlyList<SpanSnapshot> AllSpans() => _spans.ToList();

        public IReadOnlyList<MeasurementSnapshot> MeasurementsFor(string instrument) =>
            _measurements.Where(measurement => measurement.Instrument == instrument).ToList();

        public IReadOnlyList<MeasurementSnapshot> AllMeasurements() => _measurements.ToList();

        public void Dispose()
        {
            _activityListener?.Dispose();
            _meterListener?.Dispose();
        }

        private void Record(Instrument instrument, double value, ReadOnlySpan<KeyValuePair<string, object?>> tags)
        {
            var copiedTags = new Dictionary<string, object?>();
            foreach (var tag in tags)
            {
                copiedTags[tag.Key] = tag.Value;
            }
            _measurements.Enqueue(new MeasurementSnapshot(instrument.Name, value, instrument.Unit, copiedTags));
        }
    }
}
