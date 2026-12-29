# CPU, memory and frame times of builds running side by side in sample mode: at rest, then while a pointer
# sweeps their graphs. About a minute. CPU is counted in cycles: the usual process times are sampled
# every 15.6 ms and miss work this short. usage: pwsh tools/compare.ps1 <exe>, <exe> [-Flags '--dark']
param([Parameter(Mandatory)][string[]]$Exe, [int]$Rest = 30, [int]$Sweep = 10, [string]$Flags = '--light')
$ErrorActionPreference = 'Stop'
Add-Type @'
using System; using System.Diagnostics; using System.Runtime.InteropServices;
public static class Pm {
  [DllImport("user32.dll")] public static extern bool InvalidateRect(IntPtr h, IntPtr r, bool erase);
  [DllImport("kernel32.dll")] static extern bool QueryProcessCycleTime(IntPtr h, out ulong c);
  [DllImport("kernel32.dll")] static extern bool QueryThreadCycleTime(IntPtr h, out ulong c);
  [DllImport("kernel32.dll")] static extern IntPtr GetCurrentThread();
  public static ulong Cycles(Process p) { ulong c; QueryProcessCycleTime(p.Handle, out c); return c; }
  // Cycles in a millisecond: the best of a few short spins, so that being interrupted does not count.
  public static double PerMs() {
    double best = 0;
    for (int i = 0; i < 20; i++) { ulong a, b; var w = Stopwatch.StartNew(); QueryThreadCycleTime(GetCurrentThread(), out a); while (w.ElapsedMilliseconds < 10) { } QueryThreadCycleTime(GetCurrentThread(), out b); best = Math.Max(best, (b - a) / w.Elapsed.TotalMilliseconds); }
    return best;
  }
}
'@
$Exe = @($Exe -split ',' | ForEach-Object { (Resolve-Path $_.Trim()).Path }) # A list from another shell arrives as one string.
$perMs = [Pm]::PerMs()
function Frames($i, $skip) {
  # The timer is GPUI's own; it covers layout, painting and handing the frame to the GPU.
  $s = [IO.File]::Open($logs[$i], 'Open', 'Read', 'ReadWrite'); $r = New-Object IO.StreamReader $s; $all = $r.ReadToEnd(); $r.Dispose()
  $ms = @($all -split "`n" | Where-Object { $_ -match '^frame duration: ([\d.]+)(\D+)' } | ForEach-Object { $v = [double]$Matches[1]; if ($Matches[2] -match '^ms') { $v } elseif ($Matches[2] -match '^s') { $v * 1000 } else { $v / 1000 } })
  , @($ms | Select-Object -Skip $skip)
}
function Report($title, [scriptblock]$During) {
  $skip = 0..($procs.Count - 1) | ForEach-Object { (Frames $_ 0).Count }
  $a = $procs | ForEach-Object { [Pm]::Cycles($_) }; $w = [Diagnostics.Stopwatch]::StartNew()
  & $During
  $b = $procs | ForEach-Object { [Pm]::Cycles($_) }; $t = $w.Elapsed.TotalMilliseconds
  for ($i = 0; $i -lt $procs.Count; $i++) {
    $f = @(Frames $i @($skip)[$i] | ForEach-Object { $_ } | Sort-Object); $procs[$i].Refresh(); if (-not $f.Count) { $f = @(0.) }
    '{0,-6} {1,-16} {2,5:N2}% of one core  {3,4} frames: median {4:N2}, 99% {5:N2}, worst {6:N2} ms  {7:N0} MB' -f $title, (Split-Path $Exe[$i] -Leaf), ((@($b)[$i] - @($a)[$i]) / $perMs / $t * 100),
      $f.Count, $f[[int][Math]::Floor($f.Count / 2)], $f[[int][Math]::Floor($f.Count * 0.99)], $f[-1], ($procs[$i].PrivateMemorySize64 / 1MB)
  }
}
function Run($title, $flags, $seconds, [switch]$Paint) {
  $script:logs = @(); $script:procs = @()
  try {
    foreach ($e in $Exe) { $log = [IO.Path]::GetTempFileName(); $script:logs += $log; $script:procs += Start-Process $e -ArgumentList $flags -PassThru -RedirectStandardError $log }
    Start-Sleep 5; $procs | ForEach-Object { $_.Refresh() }
    Report $title {
      if (-not $Paint) { Start-Sleep $seconds; return }
      # The moves are made inside the app, so to Windows nobody is there and GPUI keeps a slow pace. Asking
      # for repaints gives it the pace a hand on the mouse gets.
      $w = [Diagnostics.Stopwatch]::StartNew()
      while ($w.Elapsed.TotalSeconds -lt $seconds) { foreach ($p in $procs) { [void][Pm]::InvalidateRect($p.MainWindowHandle, [IntPtr]0, $false) }; Start-Sleep -Milliseconds 8 }
    }
  } finally {
    $procs | ForEach-Object { Stop-Process -Id $_.Id -ErrorAction SilentlyContinue }; Start-Sleep -Milliseconds 300
    $logs | ForEach-Object { Remove-Item $_ -ErrorAction SilentlyContinue }
  }
}
$env:ZED_MEASUREMENTS = '1'
try {
  Run 'rest' "--demo --no-alert $Flags" $Rest
  Run 'sweep' "--demo --page=sweep $Flags" $Sweep -Paint
} finally { $env:ZED_MEASUREMENTS = $null }
