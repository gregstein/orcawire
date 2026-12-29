# Builds the release and puts everything a user needs in dist\OrcaWire. The first run takes several minutes.
# usage: pwsh tools/dist.ps1
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
# Keeps the names of the building PC's folders out of the programs, and builds in the C runtime, which a clean PC may lack.
$cargo = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { "$HOME\.cargo" }
$env:CARGO_ENCODED_RUSTFLAGS = @("--remap-path-prefix=$root=orcawire", "--remap-path-prefix=$cargo=cargo", "--remap-path-prefix=$HOME=home", '-Ctarget-feature=+crt-static') -join [char]0x1f
cargo build --release --manifest-path "$root\Cargo.toml" -p orcawire -p orcawire-service
if ($LASTEXITCODE) { throw 'The build failed' }
$out = New-Item -ItemType Directory -Force "$root\dist\OrcaWire"
Copy-Item "$root\target\release\orcawire.exe", "$root\target\release\orcawire-service.exe" $out
Copy-Item "$root\LICENSE" "$out\LICENSE.txt"
Push-Location $root
try { python tools\licenses.py "$out\LICENSES.txt"; if ($LASTEXITCODE) { throw 'The licence texts could not be collected' } } finally { Pop-Location }
$env:ORCAWIRE_FILES = "$out"
cargo build --release --manifest-path "$root\Cargo.toml" -p orcawire-setup
if ($LASTEXITCODE) { throw 'The setup build failed' }
Copy-Item "$root\target\release\orcawire-setup.exe" "$root\dist\OrcaWire-Setup.exe"
Get-ChildItem $out, "$root\dist\OrcaWire-Setup.exe" | ForEach-Object { '{0}  {1:N1} MB' -f $_.Name, ($_.Length / 1MB) }
