# LockScreen-litdown

When the laptop lid goes **down**, a full-screen **Locked** screen with a password box
(plus a **Show password** checkbox) appears on every monitor. It stays up, also after the
lid is opened again, until the right password is typed.

Windows only, Python 3.8+, no extra packages.

## Use

```
python lockscreen.py --set-password     # first run asks for a password anyway
python lockscreen.py                    # runs in the background, waits for lid close
python lockscreen.py --demo             # lock right now, to preview it
python lockscreen.py --install-startup  # start at login (uses pythonw.exe, no console)
python lockscreen.py --uninstall-startup
```

The password is stored as a salted PBKDF2 hash in `%APPDATA%\LockScreenLidDown\config.json`.
After 3 wrong tries the Unlock button waits a few seconds, growing up to 30 s.

## Releases

Every push to `main` builds `LockScreen-litdown.exe` (PyInstaller) and publishes it as a GitHub Release,
version `1.0.<run number>`. Run the workflow manually to pick your own version (e.g. `1.2.0`).
Nothing is uploaded as a workflow artifact.

## How it works

A hidden window registers for `GUID_LIDSWITCH_STATE_CHANGE` power notifications
(`RegisterPowerSettingNotification`). Lid closed -> the Tk overlay is shown across the whole
virtual screen, always on top.

## Limits

This is an on-top overlay, not the Windows lock screen: Ctrl+Alt+Del, Task Manager and
similar can get past it. Keep your normal Windows sign-in enabled for real security.
Windows also sleeps on lid close by default; to see the lock on an external monitor, set
Control Panel -> Power Options -> "When I close the lid" to **Do nothing**.
