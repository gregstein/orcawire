# OrcaWire manual

A network monitor and per-app firewall for Windows 11. It shows what each app sends and receives,
where it connects and what started it, and it can hold back new apps until you allow them.
History stays on your PC.

It has two parts:
- `orcawire.exe` is the window and tray icon. It runs with your normal rights.
- `orcawire-service.exe` is a Windows service. It counts traffic, applies your rules and keeps the
  history, also when the window is closed. There is no kernel driver.

## Install
Run `OrcaWire-Setup.exe` and choose Install. Windows asks for permission.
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

App totals are kept for a year. Hosts, countries, types, addresses and changes to this PC are kept for 90 days.
With Record history off, traffic, blocked connections, first connections and changes to this PC aren't saved.
Rules, live figures and other alerts go on.

## Anti-theft
Anti-theft lists what changes on this PC: what it was, when, and which program did it where Windows says so.
Select a change to see everything known about it. Export saves the listed rows as a CSV file.

| Tab | Lists |
|---|---|
| Files | Files added, changed, renamed or deleted in your Desktop, Documents, Downloads, Pictures, Videos and Music folders. Files added, renamed or deleted on USB drives. New, replaced and deleted program files elsewhere. Entries in the hosts file |
| Registry | Settings that decide what runs and how Windows protects itself, such as policies, sign-in programs, Defender exclusions, Windows Firewall, Remote Desktop and trusted root certificates |
| Processes | The programs that changed something. Select one to see what |
| Services | Services and drivers installed, removed or changed, and services that start or stop |
| Startup | Programs added to or removed from sign-in and startup, and scheduled tasks |
| Accounts | Sign-ins, unlocks, failed attempts, and accounts created, changed or deleted |
| USB | USB devices, drives and memory cards connected or disconnected |
| Programs | Programs installed, updated or uninstalled |

It starts with how things are now and lists what changes from then on. Services, startup entries, registry
settings and programs that changed while OrcaWire wasn't running are listed when it starts again, and marked as such.

Repeats within 10 minutes share a row. So do many files that one program changes in the same folder. Your files are
never opened or copied, only their names and paths are kept. Passwords in the registry and what a command is given are left
out. Changes in your own folders and settings are shown only while you are the one at the PC.

To undo a change, press its button in the list or under the details. The line at the bottom can take that back.

| Change | Button |
|---|---|
| Added to startup | Removes it. A scheduled task is turned off instead |
| Service installed, stopped or started | Turns it off, starts it or stops it |
| Start of a service changed | Changes it back |
| Registry value or root certificate added | Removes it |
| Number in the registry changed | Changes it back |
| File added, renamed or moved, or put in the Recycle Bin | Moves it to the Recycle Bin, back, or restores it |

The rest has no button: OrcaWire doesn't keep old contents of files or registry text, and leaves drivers and services
that Windows needs alone. Programs are uninstalled in Windows. If something has changed again since, OrcaWire usually
leaves it as it is and says so. What concerns everyone on the PC takes an administrator account.

Change notifications in Settings, Data shows new changes at the bottom right for a few seconds. It is off until you
turn it on.

To turn it all off, use Track changes in Settings, Data. It also pauses while Record history is off.

What it can't tell you:
- Who read or copied a file. Windows reports changes, so a copy shows up only where it lands, such as on a USB drive.
  Uploads show up as traffic of the app, not as files.
- Which program changed the contents of a file that already exists. Who added, renamed or deleted one is usually known.
- Which program started, stopped or installed a service, or made a scheduled task. Windows does that for
  them and doesn't say who asked.
- Which program changed a registry value, in some cases. Windows often leaves out the key, so a program is named
  only if it alone wrote a value of that name, type and size at that moment.
- What was changed and put back within a few seconds.
- Temporary files and what Git, Node and compilers write for themselves, which are left out.
- Changes outside the places above, apps from the Microsoft Store, and files in folders on a server.
- Sign-ins while the service wasn't running, or that Windows is set not to record.

It reports and doesn't block. It can't find or lock a stolen PC, and anyone who can use your account can delete the
list with Delete history.

## Keyboard

| Key | Does |
|---|---|
| Ctrl+1 to Ctrl+6 | Opens Traffic, Usage, Log, Devices, Anti-theft or Settings |
| Ctrl+F | Finds an app |
| F6 | Goes to a waiting request; nothing is answered until you choose |
| Esc | Closes a menu, leaves an app or clears a selection |
| Arrows, Enter, Space | In the app list: move, open, change the rule. In other lists: move and open |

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
