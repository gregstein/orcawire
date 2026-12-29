# Finds a visible window of one process by its exact title. OrcaWire can have several: 'OrcaWire',
# 'OrcaWire request' (always on top, so Windows lists it first) and 'OrcaWire mini graph'.
Add-Type @'
using System; using System.Text; using System.Runtime.InteropServices;
public static class Finder {
  delegate bool Each(IntPtr h, IntPtr p);
  [DllImport("user32.dll")] static extern bool EnumWindows(Each f, IntPtr p);
  [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr h);
  [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
  [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetWindowTextW(IntPtr h, StringBuilder s, int n);
  public static IntPtr Find(uint pid, string title) {
    IntPtr hit = IntPtr.Zero;
    EnumWindows((h, p) => {
      uint owner; GetWindowThreadProcessId(h, out owner);
      if (owner != pid || !IsWindowVisible(h)) return true;
      var s = new StringBuilder(200); GetWindowTextW(h, s, 200);
      if (s.ToString() != title) return true;
      hit = h; return false;
    }, IntPtr.Zero);
    return hit;
  }
}
'@
function Find-Window([int]$Id, [string]$Title = 'OrcaWire') { $f = [Finder]::Find($Id, $Title); if ($f -ne [IntPtr]::Zero) { $f } }
