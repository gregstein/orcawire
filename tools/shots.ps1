# Opens OrcaWire in sample mode, saves a picture of each page and reports CPU and memory.
# usage: pwsh tools/shots.ps1 -Exe target\quick\quick\orcawire.exe -Out <folder> [-MeasureSeconds 20] [-Only 'traffic*']
param([Parameter(Mandatory)][string]$Exe, [Parameter(Mandatory)][string]$Out, [int]$MeasureSeconds = 20, [string]$Only)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'window.ps1')
Add-Type -AssemblyName System.Drawing
Add-Type @'
using System; using System.Runtime.InteropServices;
public static class Cap {
  [StructLayout(LayoutKind.Sequential)] public struct R { public int L, T, Rt, B; }
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out R r);
  [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr h, IntPtr dc, uint flags);
  [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
}
'@
[void][Cap]::SetProcessDPIAware()
New-Item -ItemType Directory -Force $Out | Out-Null

function Open-OrcaWire([string[]]$Flags) {
  $p = Start-Process $Exe -ArgumentList $Flags -PassThru
  foreach ($i in 1..50) { Start-Sleep -Milliseconds 100; $p.Refresh(); if ($p.HasExited) { throw "OrcaWire exited with $($p.ExitCode)" }; if (Find-Window $p.Id) { break } }
  if (-not (Find-Window $p.Id)) { Stop-Process -Id $p.Id; throw 'No window appeared' }
  Start-Sleep -Milliseconds 900
  $p.Refresh(); $p
}

function Save-Window($p, [string]$Name) {
  $h = Find-Window $p.Id $(if ($Name -like 'alert*') { 'OrcaWire request' } elseif ($Name -like 'mini*') { 'OrcaWire mini graph' } else { 'OrcaWire' })
  if (-not $h) { return "${Name}: NO WINDOW" }
  $r = New-Object Cap+R
  [void][Cap]::GetWindowRect($h, [ref]$r)
  $bmp = New-Object Drawing.Bitmap ($r.Rt - $r.L), ($r.B - $r.T)
  $g = [Drawing.Graphics]::FromImage($bmp); $dc = $g.GetHdc()
  $ok = [Cap]::PrintWindow($h, $dc, 2) # 2 = include GPU-drawn content
  $g.ReleaseHdc($dc); $g.Dispose()
  $bmp.Save((Join-Path $Out "$Name.png")); $bmp.Dispose()
  "${Name}: captured=$ok"
}

$views = [ordered]@{
  'traffic-ocean' = '--ocean'; 'traffic-small-ocean' = '--ocean --size=900x600'; 'traffic-pointer-ocean' = '--ocean --page=sweep'; 'span-ocean' = '--ocean --page=span'; 'alert-ocean' = '--ocean'; 'mini-ocean' = '--ocean --page=mini'; 'menu-ocean' = '--ocean --page=menu'
  'app-ocean' = '--ocean --page=app'; 'usage-ocean' = '--ocean --page=usage'; 'types-ocean' = '--ocean --page=types'; 'log-ocean' = '--ocean --page=log'; 'devices-ocean' = '--ocean --page=devices'; 'settings-ocean' = '--ocean --page=settings'; 'window-ocean' = '--ocean --page=settings-window'
  'setup-ocean' = '--ocean --page=setup'; 'stopped-ocean' = '--ocean --page=stopped'; 'off-ocean' = '--ocean --page=firewall-off-later'; 'picker-ocean' = '--ocean --page=profiles'; 'long-ocean' = '--ocean --page=long --size=900x600'; 'lookalike-ocean' = '--ocean --page=app-lookalike'; 'addresses-ocean' = '--ocean --page=app-addresses'
  'traffic-light' = '--light'; 'traffic-dark' = '--dark'; 'traffic-small' = '--light --size=900x600'; 'traffic-wide' = '--light --size=1800x980'
  'traffic-small-dark' = '--dark --size=900x600'; 'traffic-wide-dark' = '--dark --size=1800x980'; 'traffic-pointer' = '--light --page=sweep'; 'traffic-pointer-dark' = '--dark --page=sweep'
  'alert-light' = '--light'; 'alert-dark' = '--dark'; 'alert-long' = '--light --page=long'; 'mini-light' = '--light --page=mini'; 'mini-dark' = '--dark --page=mini'
  'menu-dark' = '--dark --page=menu'; 'span-light' = '--light --page=span'; 'app-light' = '--light --page=app'; 'app-dark' = '--dark --page=app'
  'long-small' = '--light --page=long --size=900x600'; 'usage-light' = '--light --page=usage'; 'usage-dark' = '--dark --page=usage'; 'log-light' = '--light --page=log'; 'log-dark' = '--dark --page=log'
  'devices-light' = '--light --page=devices'; 'devices-dark' = '--dark --page=devices'; 'devices-long' = '--dark --page=devices-long --size=900x480'; 'settings-light' = '--light --page=settings'; 'settings-dark' = '--dark --page=settings'
  'replace-light' = '--light --page=replace'; 'replace-dark' = '--dark --page=replace'; 'replace-small' = '--light --page=replace --size=900x480'
  'setup-light' = '--light --page=setup'; 'setup-dark' = '--dark --page=setup'; 'stopped-light' = '--light --page=stopped'; 'settings-small' = '--dark --page=settings --size=900x480'
  'off-light' = '--light --page=firewall-off-later'; 'off-dark' = '--dark --page=firewall-off'; 'off-small' = '--light --page=firewall-off-later --size=900x600'
  'picker-light' = '--light --page=profiles'; 'picker-small' = '--dark --page=profiles --size=900x600'; 'allow-light' = '--light --page=settings-allow'; 'profiles-dark' = '--dark --page=settings-profiles'
  'types-light' = '--light --page=types'; 'types-dark' = '--dark --page=types'; 'types-small' = '--light --page=types --size=900x600'; 'hosts-dark' = '--dark --page=hosts'; 'log-live' = '--light --page=log-live'
  'origin-services' = '--light --page=app-services'; 'origin-lookalike' = '--light --page=app-lookalike'; 'origin-lookalike-dark' = '--dark --page=app-lookalike --size=900x600'; 'origin-process' = '--dark --page=app-process'; 'origin-addresses' = '--light --page=app-addresses'
  'data-light' = '--light --page=settings-data'; 'data-small-dark' = '--dark --page=settings-data --size=900x480'; 'window-light' = '--light --page=settings-window'; 'window-dark' = '--dark --page=settings-window'; 'about-light' = '--light --page=settings-about'
  'limit-small' = '--light --page=settings-limit --size=900x600'; 'about-small' = '--dark --page=settings-about --size=900x480'
}
$names = @($views.Keys | Where-Object { -not $Only -or $_ -like $Only })
for ($i = 0; $i -lt $names.Count; $i += 4) { # A few at a time: quick, without loading the PC.
  $open = @()
  try {
    $batch = $names[$i..([Math]::Min($i + 3, $names.Count - 1))]
    foreach ($n in $batch) { $open += Start-Process $Exe -ArgumentList (@('--demo') + $views[$n].Split(' ')) -PassThru }
    Start-Sleep -Milliseconds 2500
    for ($k = 0; $k -lt $open.Count; $k++) { $open[$k].Refresh(); if ($open[$k].HasExited) { "$($batch[$k]): EXITED $($open[$k].ExitCode)" } else { Save-Window $open[$k] $batch[$k] } }
  } finally { $open | ForEach-Object { Stop-Process -Id $_.Id -ErrorAction SilentlyContinue } }
}
if (-not $MeasureSeconds) { return }

$p = Open-OrcaWire @('--demo')
try {
  Start-Sleep 3; $p.Refresh(); $c = $p.TotalProcessorTime.TotalMilliseconds; $w = [Diagnostics.Stopwatch]::StartNew()
  Start-Sleep $MeasureSeconds; $p.Refresh()
  $cpu = ($p.TotalProcessorTime.TotalMilliseconds - $c) / $w.ElapsedMilliseconds * 100
  'one repaint a second: {0:N2}% of one core, {1:N0} MB private, {2:N0} MB working set' -f $cpu, ($p.PrivateMemorySize64 / 1MB), ($p.WorkingSet64 / 1MB)
} finally { Stop-Process -Id $p.Id -ErrorAction SilentlyContinue }
