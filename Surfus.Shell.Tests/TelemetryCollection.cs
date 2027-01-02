namespace Surfus.Shell.Tests;

/// <summary>
/// Serializes telemetry listener tests so process-wide ActivitySource and Meter listeners
/// only observe operations started by the test that installed them.
/// </summary>
[CollectionDefinition("Telemetry", DisableParallelization = true)]
public class TelemetryCollection;
