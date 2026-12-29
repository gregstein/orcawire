# OrcaWire manual

A network monitor and per-app firewall for Windows 11. It shows what each app sends and receives,
where it connects and what started it, and it can hold back new apps until you allow them.
History stays on your PC.

It has two parts:
- `orcawire.exe` is the window and tray icon. It runs with your normal rights.
- `orcawire-service.exe` is a Windows service. It counts traffic, applies your rules and keeps the
  history, also when the window is closed. There is no kernel driver.

## Install
Unpack the zip, keep the files in one folder, run `orcawire.exe` and choose Install. Windows asks for permission.
OrcaWire starts in Don't ask and blocks nothing until you block an app or change the mode.

OrcaWire then opens in the notification area whenever someone signs in, so it can ask about new apps. Each
user can turn that off with Open at sign-in in Settings, Window. Without it, Ask to connect holds back new apps
until you open OrcaWire and answer.

To remove it, use Windows Settings, Installed apps. That also deletes your rules, history and backup.

## The firewall switch and modes
The switch and the three modes sit together on the Traffic page and in the tray menu.

| Mode | Effect |
|---|---|
| Don't ask | Blocks only the apps you blocked |
| Ask to connect | Also holds back outgoing connections of apps without a rule, and asks you |
| Block all | Blocks everything except traffic inside this PC and getting a network address |

A mode applies on the first click and stays until you choose another, also after a restart. Block all cuts
off remote control apps too, so don't choose it over a remote session.

With the switch off, OrcaWire blocks nothing, not even apps you blocked. Your rules and mode are kept
for when you turn it on again. Windows Firewall is separate: OrcaWire doesn't change its settings
and can't let through what it blocks.

Set a rule in the app list: allow or block, always or for 1 hour. "Allow apps already seen" in Settings, Firewall
allows most apps with a verified publisher and no rule. It leaves out apps waiting for an answer and
programs that run others, such as PowerShell.

A rule for an app with a verified publisher survives updates. Without one, the rule belongs to that exact
file. If the file changes, an allowed app counts as new and a blocked app stays blocked.

## When an app asks
In Ask to connect, a request opens at the top right of the screen and stays until you answer it or it no
longer applies. It names the app, its publisher, where it wants to connect and what started it, if known.
Allow or Block covers every address the app uses. Choose Always, Until restart or 1 hour.

The request never takes the keyboard by itself. Press F6 in OrcaWire to go to it. A click in the first
half second is ignored, in case you were aiming at something else. After you allow an app, you may have
to try again in it.

## Profiles
A profile is a set of app rules with its own mode, such as one for home and one for public Wi-Fi. Add one in
Settings, Firewall. It starts as a copy of the profile in use, temporary rules included, and is used right away.
After that, changes to one don't affect the other. With more than one, you can switch on the Traffic page.
The firewall switch and the history are shared by all profiles.

## Finding out what an app is
Select an app to see its graph and three views:
- Origin says what the file is, who published it, what started it and which processes run now. It points out
  a Windows program's name in the wrong folder, for example. Open a process to see its command line.
- Addresses lists where the app connected.
- Blocked lists what OrcaWire stopped, and why.

OrcaWire tells you what it found. It doesn't scan for malware, and a verified publisher only says who
signed the file.

"Started by" goes back to when the service last started. A program that ended before OrcaWire saw it can't be
named, and OrcaWire says so.

## Traffic, usage and log
On the Traffic page, point at the graph to read a moment, or drag across it to list only the apps active
then. Settings, Window has a mini graph that stays on top of other windows. Drag it to move it, double-click it
to open OrcaWire.

Usage adds traffic up by app, host, country or type. A type is a port with its usual use, such as 443 for
HTTPS, and the apps that used it. The usual use doesn't prove what the traffic was.

The Log lists first connections, blocked attempts, changed apps, new devices, and changes to DNS servers
and proxy settings. Export on Usage and Log saves the listed rows as a CSV file, with times in UTC.

App totals are kept for a year. Hosts, countries, types and addresses are kept for 90 days. With Record
history off, traffic, blocked connections and first connections aren't saved. Rules, live figures and
other alerts go on.

## Keyboard

| Key | Does |
|---|---|
| Ctrl+1 to Ctrl+5 | Opens Traffic, Usage, Log, Devices or Settings |
| Ctrl+F | Finds an app |
| F6 | Goes to a waiting request; nothing is answered until you choose |
| Esc | Closes a menu, leaves an app or clears a selection |
| Arrows, Enter, Space | In the app list: move, open, change the rule |

## If something goes wrong
**You are offline and suspect OrcaWire.** Turn the firewall switch off. If the window doesn't help, open
"OrcaWire - restore internet access" from the Start menu, or run this in PowerShell as administrator:

    & "C:\Program Files\OrcaWire\orcawire-service.exe" --recover

In Command Prompt, leave out the `&`. This stops the service and removes every block OrcaWire set. The
service starts again with Windows, in Don't ask, and apps you blocked are then blocked again.

**OrcaWire can't reach its service.** Choose Repair. It sets the service up again, turns the firewall on and
switches to Don't ask. Your rules stay. While the service is stopped, new apps aren't held back. Apps you
always block stay blocked, except Windows services.

## Protection against tampering
- The service takes commands only from the window it started itself. Another program on your account can ask it to show
  the window and nothing else.
- Windows refuses to stop, disable or delete the service, even for administrators. OrcaWire's own uninstaller and the
  recovery shortcut still work.
- If something ends the window or the service, it is started again within seconds. If something changes how the service
  starts, OrcaWire puts it back.
- Each of these gets an entry in the Log, and so does every change of the firewall switch, mode or profile.

## Limits
- Windows can't pause a connection for a program without a driver. A new app's first attempt fails while
  you decide, and some apps need a second try.
- Ask to connect holds back outgoing connections only. Windows Firewall handles incoming ones.
- Ask to connect and Block all start with the service, so they don't hold during the first moments after
  Windows starts.
- Host names come from Windows lookups. Apps with their own encrypted lookups show an address.
- A program that fakes mouse clicks can press OrcaWire's buttons, and one with administrator rights can get past its
  protection.
- Remote Desktop sessions can't control OrcaWire.
- Screen readers can't read the window: this version of GPUI doesn't support them.
