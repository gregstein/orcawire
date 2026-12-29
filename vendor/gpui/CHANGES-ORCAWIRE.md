# Changes to GPUI 0.2.2

This is a copy of the `gpui` 0.2.2 crate by Zed Industries (Apache-2.0, see `LICENSE-APACHE`), changed for OrcaWire.
Each place is marked "weir patch" or "OrcaWire" in the source. All of it is in the Windows platform code unless noted.

- The vsync thread skips hidden windows and slows down without input.
- Text that is too long ends in an ellipsis (`src/elements`, `src/text_system`).
- Losing a screen or the graphics device does not show hidden windows.
- WM_QUIT counts only when the program itself asked for it.
- WM_DPICHANGED and the message about a lost graphics device check the pointer or the sender before using it.
- A missing drop helper no longer stops the program from starting.
