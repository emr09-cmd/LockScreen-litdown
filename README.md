# LockScreen-litdown

When the laptop lid goes **down**, the normal **Windows lock screen** comes up (same as Win+L).
Unlock with your usual Windows sign-in; the eye button in the password box shows the password.

Windows only. Download `LockScreen-litdown.exe` from [Releases](../../releases) and run it,
or run `python lockscreen.py` (Python 3.8+, no extra packages).

## Use

```
LockScreen-litdown.exe                    runs in the background, waits for lid close
LockScreen-litdown.exe --demo             lock Windows right now, to test
LockScreen-litdown.exe --install-startup  start at login
LockScreen-litdown.exe --uninstall-startup
LockScreen-litdown.exe --version
```

To stop it, end `LockScreen-litdown.exe` in Task Manager.

## Releases

Every push to `main` builds `LockScreen-litdown.exe` (PyInstaller) and publishes it as a GitHub Release,
version `1.0.<run number>`. Run the workflow manually to pick your own version (e.g. `1.2.0`).
Nothing is uploaded as a workflow artifact.

## How it works

A hidden window registers for `GUID_LIDSWITCH_STATE_CHANGE` power notifications
(`RegisterPowerSettingNotification`). Lid closed -> `LockWorkStation()`.
