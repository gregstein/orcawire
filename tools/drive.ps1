# Clicks and types in a sample-mode window by posting messages to it, so the real mouse and
# keyboard are left alone. usage: pwsh tools/drive.ps1 -Exe <orcawire.exe> -Out <folder>
param([Parameter(Mandatory)][string]$Exe, [Parameter(Mandatory)][string]$Out)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'window.ps1')
Add-Type -AssemblyName System.Drawing
Add-Type @'
using System; using System.Runtime.InteropServices;
public static class Drv {
  [StructLayout(LayoutKind.Sequential)] public struct R { public int L, T, Rt, B; }
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out R r);
  [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr h, IntPtr dc, uint flags);
  [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
  [DllImport("user32.dll")] public static extern bool PostMessageW(IntPtr h, uint m, IntPtr w, IntPtr l);
}
'@
[void][Drv]::SetProcessDPIAware()
New-Item -ItemType Directory -Force $Out | Out-Null
function Msg($m, $w, $x, $y) { [void][Drv]::PostMessageW($h, $m, [IntPtr]$w, [IntPtr](($y -shl 16) -bor $x)) ; Start-Sleep -Milliseconds 60 }
function Move-To($x, $y, $held = 0) { Msg 0x200 $held $x $y }
function Click($x, $y) { Move-To $x $y; Msg 0x201 1 $x $y; Msg 0x202 0 $x $y; Start-Sleep -Milliseconds 120 }
function Key($vk) { [void][Drv]::PostMessageW($h, 0x100, [IntPtr]$vk, [IntPtr]1); Start-Sleep -Milliseconds 60; [void][Drv]::PostMessageW($h, 0x101, [IntPtr]$vk, [IntPtr]0xC0000001L); Start-Sleep -Milliseconds 120 }
function Shot($name) {
  $r = New-Object Drv+R; [void][Drv]::GetWindowRect($h, [ref]$r)
  $bmp = New-Object Drawing.Bitmap ($r.Rt - $r.L), ($r.B - $r.T); $g = [Drawing.Graphics]::FromImage($bmp); $dc = $g.GetHdc()
  [void][Drv]::PrintWindow($h, $dc, 2); $g.ReleaseHdc($dc); $g.Dispose(); $bmp.Save((Join-Path $Out "$name.png")); $bmp.Dispose(); $name
}
# Which of the app's windows the messages go to.
function Use-Window($Title) { $script:h = Find-Window $app $Title; if (-not $h) { throw "No window called $Title" } }
function With-OrcaWire([string]$Flags, [scriptblock]$Do) {
  $p = Start-Process $Exe -ArgumentList $Flags -PassThru
  try { Start-Sleep 2; $script:app = $p.Id; Use-Window 'OrcaWire'; & $Do; $p.Refresh(); if ($p.HasExited) { "EXITED $($p.ExitCode)" } }
  finally { Stop-Process -Id $p.Id -ErrorAction SilentlyContinue }
}
With-OrcaWire '--demo --light' {
  Move-To 500 150; Shot 'hover'
  Msg 0x201 1 300 150; Move-To 380 150 1; Move-To 600 150 1; Shot 'dragging'; Msg 0x202 0 600 150; Start-Sleep -Milliseconds 200; Shot 'dragged'
  Key 0x1B; Shot 'escaped'
  Use-Window 'OrcaWire request'; Click 300 370; Shot 'allowed'      # Allow the first app...
  Click 300 392; Shot 'too-soon'    # ...the next one now shows, for less than half a second.
  Use-Window 'OrcaWire'; Shot 'after-answers'
}
With-OrcaWire '--demo --dark' {
  Click 1020 362; Shot 'menu'; Click 960 463; Start-Sleep -Milliseconds 200; Shot 'blocked-by-menu'
  Click 1027 718; Start-Sleep -Milliseconds 200; Shot 'after-undo'
  Click 200 405; Shot 'app-opened'; Key 0x1B; Shot 'app-closed'
  Key 0x20; Shot 'space-menu'; 1..3 | ForEach-Object { Key 0x09 }; Key 0x0D; Start-Sleep -Milliseconds 200; Shot 'blocked-by-keys'
  1..3 | ForEach-Object { Key 0x09 }; Shot 'tabbed'
}
With-OrcaWire '--demo --light' {
  Click 324 67; Shot 'paused'; Click 324 67
  Click 735 67; Start-Sleep -Milliseconds 300; Shot 'firewall-off'
  Click 1020 67; Shot 'mode-while-off'   # Out of reach: nothing may change.
  Click 735 67; Start-Sleep -Milliseconds 300; Shot 'firewall-on'
  Click 1020 67; Start-Sleep -Milliseconds 300; Shot 'block-all'
}
With-OrcaWire '--demo --dark --page=types' {
  Click 200 447; Shot 'port-opened'; Click 200 227; Shot 'port-closed'
  Click 200 315; Shot 'app-behind-port'; Key 0x1B; Shot 'back-to-ports'
}
With-OrcaWire '--demo --light --page=app' {
  1..8 | ForEach-Object { Key 0x09 }; Shot 'app-rule-focused'; Key 0x0D; Shot 'app-rule-menu'; 1..3 | ForEach-Object { Key 0x28 }; Key 0x0D; Start-Sleep -Milliseconds 200; Shot 'app-blocked-by-keys'; Key 0x09; Shot 'app-next-focus'
}
With-OrcaWire '--demo --light' {
  Key 0x75; Use-Window 'OrcaWire request'; Shot 'alert-keys'; Key 0x09; Shot 'alert-tab'
}
With-OrcaWire '--demo --light --page=settings' {
  Click 100 66; Click 742 238; Shot 'confirm-clear'   # Data, Delete
  Click 160 66; Shot 'settings-window'; Click 100 66; Shot 'question-gone'
}
