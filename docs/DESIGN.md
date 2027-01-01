# OrcaWire

A Windows network monitor and per-app firewall. It used to be called Weir; that name may appear only where
the old product is meant.

## Identity
- The logo, a faceted orca, was supplied by the author. `tools/make_icon.py` makes every icon from
  `assets-src/orcawire-logo.png`. The tray icon adds its state as a shape, not only a colour: a dot for waiting, a
  bar for Block all, a slash for off, grey for stopped.
- Original layout, palette and copy. No other product's artwork, text or colours.
- Main view: one waterline. Downloads rise above it, uploads hang below it, on one shared scale.
- Below it, a dense app ledger. Rules are edited in the row, not in a separate dialog.
- Ocean is the default look, whatever Windows is set to. Its navy, steel blue and aqua come from the logo: title bar
  `062D47`, ground `093755`, plot `0E405F`. It is blue water, never near black. Light (a mid-light grey, never white),
  Dark and Windows setting stay available.
- Aqua (`accent`) means chosen, open, on or focused, and is used for nothing else. The logo's node on a wire marks the
  open page and each program in a "started by" chain. The fin in still water belongs to empty pages.
- Ocean pages are one column of water: lit under the title bar, dark at the bottom, with a still swell line where the
  title bar meets it. Short pages end in a sea floor, only where 170 px are free and never behind text. Scenery is still,
  drawn from `scene.rs`, and only in Ocean. Light and Dark stay plain.
- Wherever down and up are drawn together, down rises above a line and up hangs below it: graphs, the last minute of
  each app, usage bars. The small app waves share one square-root scale, which their column head explains.
- Gradients belong to water, waves and bars. No glow, small radii, tabular figures, Phosphor icons.
- Download is blue, upload is sand. Red is reserved for blocked, always with an icon or a label.
- Text, muted text and blocked pass 4.5:1 on every surface; edge, accent, down and up pass 3:1. Tests in `theme.rs`
  check it. Ocean's pairs were also checked with WebAIM's contrast checker on 2026-12-28, on the lightest
  water and on hovered and pressed surfaces too.
- Keyboard focus is an accent ring or an accent fill, never only a hover tint.

## Processes
- `orcawire-service` (LocalSystem): ETW byte counts, WFP filters, changes to the PC, history database, named pipe.
- `orcawire` (the user's rights): GPUI interface and tray icon. It holds no firewall logic. The service starts the
  window itself; `orcawire.exe` from the Start menu or at sign-in only asks for it and ends (`link::hand_over`).
- The installer adds one `Run` value for all users, `orcawire.exe --tray`: tray icon and alerts, no window, no focus and no
  message if the service is late. The setting belongs to the user's own preferences: off, that start ends at once.

## Rules that must hold
1. The UI thread does no file, network, pipe or icon-extraction work.
2. Until the user accepts the install, nothing is blocked and nothing on the system changes.
3. If the service stops or crashes, only apps that are always blocked stay blocked. Every other filter, for Ask
   to connect, Block all and temporary blocks, is dynamic, so Windows removes it with the session. A block on
   svchost.exe is dynamic too, because lasting it could cut off all Windows services.
4. No history or traffic data leaves the PC. Countries come from a bundled file. Scan network contacts addresses on
   the local networks only, and only on a click. That includes networks Windows marks as public, as many homes are;
   without a click, devices on those are not listed.
5. A request is answered only for the app and file it showed. A click within half a second of a new
   request appearing is ignored, and no key moves focus onto Allow or Block by itself.
6. Nothing that arrives by itself may move what is under the pointer: strips dock at the bottom.
7. Undo is offered only where it restores exactly what was there.
8. The firewall switch, a mode or a profile applies on the first click and stays, also after a restart. Nothing asks
   for a confirmation and nothing turns itself back, unless Windows refuses the firewall rules.

## Protection
What it is for: a program with the user's rights must not switch the firewall off, change rules or end OrcaWire. One with
administrator rights can always win, but not with the ordinary commands, and not without a line in the Log.
- **Commands.** The service takes them only from the window it started, over a private pipe with a random name that only
  SYSTEM can open. The public pipe knows one wish: open the window. The program asking checks that the service answers.
- **The window.** Its process and threads are closed to the user's other programs (`guard.rs`, `shut.rs`), and only
  libraries signed by Microsoft load into it. That rule is never relaxed by itself. Forged WM_QUIT, WM_CLOSE and
  WM_ENDSESSION do nothing: only what the user does in OrcaWire closes it. Ended otherwise, it is back within seconds, at
  most five times in ten minutes.
- **The service.** Its access list refuses stop, pause, change and delete to everybody. Administrators may still change
  the list, which is how install, uninstall and `--recover` get in (`unlocked`). It starts again a second after a crash or
  a kill. `watch_setup` puts its start type, program, restarts, list and the sign-in entry back.
- **The Log.** Every change of the switch, mode or profile is an entry, already read. Interference is one, unread.
- **Never lock the user out.** Installed apps, the recovery shortcut and installing another version always work.
- **Not covered:** simulated clicks (blocking them would also stop portable remote-control programs), programs with
  administrator rights that change the access list or load a driver, and safe mode. Closing those takes a driver and
  Microsoft's signature for protected services.

## Anti-theft
- It lists what changed on the PC and blocks, scans and judges nothing. No row is an alert.
- **Undo** happens only when the user presses the button. `Change::fix` in `proto` decides from the row what is possible,
  for the window and the service alike. The window sends the id of a change, never a path or a value, and the service
  acts on its own row (`undo.rs`). It checks that the thing still is what the row says, touches a user's registry with
  that user's rights, and the rest of Windows only for administrators. Files are moved by the window itself, which has
  no more rights than the user. What was removed is kept in memory for taking it back, the last 20, until the service
  stops. It is never written to the database, as it may hold what rows leave out.
- **Change notifications** (`news.rs`) are off by default. They gather in one window above the mini graph, hold still under
  the pointer, leave out what undoing caused, and never take the keyboard or the place of a request.
- **What changed** comes from sources that don't miss things quietly: folder notifications for personal folders, and for the
  rest a reading every 2 to 20 seconds that is compared with the last one (`watch.rs`, `changes.rs`). What can be
  lost says so with a row of its own.
- **Who did it** comes from a second ETW session, `OrcaWire-Changes` (`trail.rs`), apart from the one that counts traffic. A
  program is named only when it alone fits by path, or by value name, type and size, within 6 seconds, and no events
  were lost around then. Otherwise the row says it isn't known, or that Windows doesn't report it. Never a guess.
- New program files outside personal folders, and files on USB drives, are found through ETW only. Nothing holds a USB
  drive open, or it could not be removed safely.
- Files settle for 3 seconds, so saving a document is one change and temporary files are none. Repeats within 10 minutes
  are one row, many files of a folder are one, and an area starts at most 200 rows a minute. Kept: 90 days, 20,000
  file rows and 5,000 of each other area.
- The service can see every user's folders. Rows about a user's own folders and settings carry that user's SID and are only
  sent while that user is at the PC. Their folders are opened with their rights, so that a link can't show more.
- One key or file that can't be read costs only itself and gets a row. What is read at one place is limited to 8 MB, because
  users can fill their own keys and the firewall runs in the same process.
- A new reading is saved only after the changes found in it are on their way, so a restart loses none.
- Values whose names speak of passwords and the like are not read out, and of a command only the program is kept.
- Off, or with Record history off, nothing is watched, and how things were is forgotten.

## Firewall switch, modes and profiles
- The switch and the modes share one outline, because the modes mean nothing while it is off. Off keeps the chosen
  mode visible but out of reach.
- Off removes every filter OrcaWire set, blocks included. Rules and mode are kept. A blocked app then reads "not in
  force" in the ledger.
- The switch belongs to all profiles. Rules and mode belong to one profile. A new profile copies the one in use and is
  used at once. The picker shows only when there is more than one.

## The request alert
- Its own window, 400 wide, at the top right of the main window's screen. It stays until the request is answered or
  withdrawn, and comes back if it was closed, hidden or left off every screen.
- It never takes the keyboard by itself, only through F6 or the note in the title bar.
- Block and Allow have equal size and weight. OrcaWire gives facts and leaves the choice to the user.
- Its lines keep their places, so the buttons don't move while details arrive.

## Mini graph
220 by 72, always on top, never takes the keyboard. Bottom right until moved, then where it was left. Drag to move,
double-click to open OrcaWire.

## Motion
- Water drifts with time, a signal travels the wire, values settle. Motion comes from data or from a click; there is no
  decoration that moves by itself.
- It goes through `motion.rs`: no timers and no frames at rest, none in a hidden window, none when Windows' animation
  effects are off. On battery only what a click starts moves.
- Text and figures are final in the first frame. Nothing delays a click, moves a target or lets a guarded click through.
- Moving by keyboard shortcut is instant.

## Drawing without lag
- The graph's waves are thin gradient rectangles in one layer, worked out once per change. A filled path costs GPUI a
  separate pass over the window.
- The wave is smoothed (about 6 s in the live view) and the scale label says so. Figures, totals and the readout at
  the pointer are always exact.
- The window is made of `Part`s that redraw on their own, so moving over the graph reuses its waves, the list and the
  title bar.
- `Part::still` redraws only when the number from its `shows` function changes. Anything drawn in the title bar must be
  hashed in `title_shows()`, and anything drawn in the controls in `controls_show()`. Otherwise it stays out of date
  on screen.

## Answers to a click
- `glide.rs` draws them on `motion.rs`: the underline travels to the chosen tab (220 ms), the fill to the chosen mode
  (140 ms), usage bars rise (300 ms), a line under a rule meets for Allowed and parts for Blocked (460 ms), a line in the
  alert fills until a click counts, and a signal hops while the network is scanned.
- What was asked for happens at once; only its mark moves. Figures and words never move, and nothing waits for a
  movement. One that is interrupted goes on from where it is.
- Only news moves: a click, or a state that changed within the last half second. Ctrl+1 to 6, the start, refreshes,
  filters, resizing and what changed in a hidden window show the end state.
- A rule's line and the switch start when the service confirms, not at the click.
- The alert's line uses the same clock as the guard that ignores clicks. Whoever changes `front` must notify, or the line
  promises too early.
- Words on a moving fill are drawn twice, in both inks, and cut at its edge. The fill moves sideways only.
- Usage, Log, Devices, Anti-theft, Settings and an app's page are one `Part`, `body`, so frames of the title bar don't draw them.
  Traffic is not in it, because parts inside a redrawn part are all drawn again.

## Scale
- Type: 12/16, 14/20, and 24/32 or 28/36 for a page's one figure or title. Weights 400, 500, 600.
- Space: 4, 8, 12, 16, 20 (page edge), 24, 32. Bars and rows 44, column heads 36.
- Leading pictures sit in a 24 px slot, so text starts at the same edge on every page.
- Figures: the unit has its own slot, so digits stay in line when units change.
- Settings has tabs like the other pages: Firewall (with profiles), Data, Window, About. A new setting goes in one of them.
- Underlines mark pages and views. Joined, outlined segments are settings with a few values.

## Words
- Don't ask, Ask to connect, Block all (modes). Rule: Allowed, Blocked, Not set. Publisher, not signer. Attempt,
  not try. The OrcaWire service, or "its service", for the background program.
- No verdicts. Say "no verified publisher", never "safe" or "unsafe". Say what OrcaWire saw, not what must have
  happened: "First connection seen from", not "connected for the first time".
- With the switch off, "OrcaWire blocks nothing", not "nothing is blocked": Windows Firewall may still block.
- After setting a rule, "is set to Blocked", because the mode and the switch decide what happens.
- An error says what failed, what state the PC is in and what to do next. Windows' own text goes last.
- Short sentences, sentence case, straight quotes, no dashes as punctuation.
