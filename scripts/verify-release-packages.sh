#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/surfus-release-verify.XXXXXX")"
YANG_GENERATOR_RELEASE_DIR="$REPO_ROOT/Surfus.Shell.Yang.Generator/bin/Release"

cleanup() {
    rm -rf "$TMP_ROOT"
    rm -rf "$YANG_GENERATOR_RELEASE_DIR"
}
trap cleanup EXIT

cd "$REPO_ROOT"

FEED="$TMP_ROOT/feed"
mkdir -p "$FEED"
dotnet pack Surfus.Shell -c Release -o "$FEED" --nologo
dotnet pack Surfus.Shell.Network -c Release -o "$FEED" --nologo

CONSUMER="$TMP_ROOT/consumer"
mkdir -p "$CONSUMER"
cat > "$CONSUMER/NuGet.config" <<EOF
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <packageSources>
    <clear />
    <add key="staging" value="$FEED" />
    <add key="nuget.org" value="https://api.nuget.org/v3/index.json" />
  </packageSources>
</configuration>
EOF

cat > "$CONSUMER/Consumer.csproj" <<'EOF'
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net10.0</TargetFramework>
    <ImplicitUsings>enable</ImplicitUsings>
    <Nullable>enable</Nullable>
  </PropertyGroup>
  <ItemGroup>
    <PackageReference Include="Surfus.Shell" Version="3.0.0" />
    <PackageReference Include="Surfus.Shell.Network" Version="1.0.0" />
  </ItemGroup>
</Project>
EOF

cat > "$CONSUMER/Program.cs" <<'EOF'
using System.Net.Sockets;
using System.Text;
using Surfus.Shell;
using Surfus.Shell.Authentication;
using Surfus.Shell.Network;

const string host = "example.com";
const ushort port = 22;

await using var client = new SshClient(host, port)
{
    // Verify the server against ~/.ssh/known_hosts before authenticating.
    HostKeyCallback = KnownHosts.CreateCallback(host, port),
};

// Use a short timeout for connecting and authenticating.
// Load credentials from your secret store or environment, not source control.
using (var connectTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(30)))
{
    await client.ConnectAsync(connectTimeout.Token);
    await client.AuthenticateAsync("user", "password", connectTimeout.Token);
}

var ct = CancellationToken.None;
using var commandTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
var result = await client.RunCommandAsync("echo hello", commandTimeout.Token);

Console.WriteLine(result.StandardOutput.Trim());
Console.Write(result.StandardError);
Console.WriteLine($"Exit code: {result.ExitCode?.ToString() ?? "(not provided)"}");

NetworkDeviceProfile profile = new AristaEosProfile();
Console.WriteLine(profile.GetType().Name);
EOF

(
    cd "$CONSUMER"
    NUGET_PACKAGES="$TMP_ROOT/nuget-packages" dotnet build -c Release --nologo
)
echo "Verified staging-feed consumer with Surfus.Shell and Surfus.Shell.Network"

YANG_ROOT="$TMP_ROOT/yang"
mkdir -p "$YANG_ROOT"
rm -rf \
    "$REPO_ROOT/Surfus.Shell.Yang.Generator/bin/Release" \
    "$REPO_ROOT/Surfus.Shell.Yang.Generator/obj/Release" \
    "$REPO_ROOT/Surfus.Shell.Yang/bin/Release" \
    "$REPO_ROOT/Surfus.Shell.Yang/obj/Release"

STALE_DLL="$YANG_GENERATOR_RELEASE_DIR/netstandard2.0/Surfus.Shell.Yang.Generator.dll"
mkdir -p "$(dirname "$STALE_DLL")"
printf 'stale generator placeholder' > "$STALE_DLL"

dotnet pack Surfus.Shell.Yang -c Release --artifacts-path "$YANG_ROOT/artifacts" -o "$YANG_ROOT/artifacts-package" --nologo
GENERATOR_ARTIFACT="$(find "$YANG_ROOT/artifacts/bin/Surfus.Shell.Yang.Generator" -name Surfus.Shell.Yang.Generator.dll -print -quit)"
if [ -z "$GENERATOR_ARTIFACT" ]; then
    echo "Could not find the generator built under --artifacts-path." >&2
    exit 1
fi
unzip -p "$YANG_ROOT/artifacts-package/Surfus.Shell.Yang.1.0.0.nupkg" analyzers/dotnet/cs/Surfus.Shell.Yang.Generator.dll > "$YANG_ROOT/artifacts-analyzer.dll"
cmp "$YANG_ROOT/artifacts-analyzer.dll" "$GENERATOR_ARTIFACT"
if cmp -s "$YANG_ROOT/artifacts-analyzer.dll" "$STALE_DLL"; then
    echo "The YANG package included the stale generator from the hard-coded path." >&2
    exit 1
fi
rm -rf "$YANG_GENERATOR_RELEASE_DIR"

dotnet pack Surfus.Shell.Yang -c Release -o "$YANG_ROOT/default-package" --nologo
GENERATOR_DEFAULT="$(find "$REPO_ROOT/Surfus.Shell.Yang.Generator/bin/Release" -name Surfus.Shell.Yang.Generator.dll -print -quit)"
unzip -p "$YANG_ROOT/default-package/Surfus.Shell.Yang.1.0.0.nupkg" analyzers/dotnet/cs/Surfus.Shell.Yang.Generator.dll > "$YANG_ROOT/default-analyzer.dll"
cmp "$YANG_ROOT/default-analyzer.dll" "$GENERATOR_DEFAULT"
echo "Verified default and --artifacts-path YANG packages contain the generator built by the invocation"
