using System;
using System.Collections.Generic;

namespace Surfus.Shell.Network;

/// <summary>
/// Defines prompts and CLI behavior for a network device platform. Subclass this
/// type to support another vendor without changing the session API.
/// </summary>
public abstract class NetworkDeviceProfile
{
    /// <summary>A short profile identifier such as <c>arista-eos</c>.</summary>
    public abstract string Name { get; }

    /// <summary>
    /// Prompt patterns that identify the current mode and mark command completion.
    /// Patterns should match complete prompt lines and require named groups
    /// <c>prompt</c> and <c>hostname</c>. More specific patterns, such as configuration
    /// prompts, should appear before broader prompt patterns. The session requires a
    /// match to end at the end of buffered output.
    /// </summary>
    public abstract IReadOnlyList<NetworkPromptPattern> PromptPatterns { get; }

    /// <summary>
    /// How to enter privileged mode, or <c>null</c> when the platform has no separate
    /// enable step. Profiles that define an enable procedure need a Privileged prompt pattern.
    /// </summary>
    public virtual NetworkEnableProcedure? EnableProcedure => null;

    /// <summary>
    /// How to enter and exit configuration mode, or <c>null</c> when unsupported.
    /// Profiles that define a configuration procedure need a Configuration prompt pattern.
    /// </summary>
    public virtual NetworkConfigurationProcedure? ConfigurationProcedure => null;

    /// <summary>
    /// Commands sent in order during initialization to disable paging. Command
    /// errors are ignored so a device that rejects a specific paging command can
    /// still initialize.
    /// </summary>
    public virtual IReadOnlyList<string> PagingSuppressionCommands => Array.Empty<string>();

    /// <summary>
    /// Regular expressions that recognize command failures in command output.
    /// Matching output makes <see cref="NetworkCommandResult.IsError"/> true.
    /// </summary>
    public virtual IReadOnlyList<string> CommandErrorPatterns => Array.Empty<string>();

    /// <summary>
    /// Regular expressions that match complete lines of prompt context, such as
    /// edit or chassis status lines, that immediately precede a prompt. Trailing
    /// context lines are removed from command output.
    /// </summary>
    public virtual IReadOnlyList<string> TrailingPromptContextPatterns => Array.Empty<string>();
}
