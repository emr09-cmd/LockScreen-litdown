#!/usr/bin/env python3
"""
LockScreen-litdown
==================
When the laptop lid goes DOWN (closes), the normal Windows lock screen is shown
(the same as pressing Win+L). You unlock it with your usual Windows sign-in
(password / PIN / Hello); the eye button on the password box shows the password.

Windows only (lid detection uses the Win32 power-setting notification
GUID_LIDSWITCH_STATE_CHANGE). No third-party packages needed.

Usage
-----
    python lockscreen.py                      run in the background (waits for lid close)
    python lockscreen.py --demo               lock Windows right now, for testing
    python lockscreen.py --install-startup    start automatically at login
    python lockscreen.py --uninstall-startup
    python lockscreen.py --version

Tip: use pythonw.exe instead of python.exe to run without a console window.
"""

import argparse
import ctypes
import os
import sys
import threading
import time

APP = "LockScreenLidDown"
VERSION = "dev"  # replaced with the release version by the GitHub workflow
IS_WIN = sys.platform == "win32"


def lock_windows():
    """Show the normal Windows lock screen (like Win+L)."""
    ctypes.windll.user32.LockWorkStation()


def message_box(text):
    ctypes.windll.user32.MessageBoxW(None, text, APP, 0x10)  # MB_ICONERROR


# --------------------------------------------------------------------------
# Lid watcher (Windows): hidden window + RegisterPowerSettingNotification
# --------------------------------------------------------------------------
def watch_lid(on_closed, on_error):
    """Blocks forever; calls on_closed() each time the lid is closed."""
    from ctypes import wintypes

    user32 = ctypes.WinDLL("user32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    LRESULT = ctypes.c_ssize_t
    WNDPROC = ctypes.WINFUNCTYPE(
        LRESULT, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM
    )

    class GUID(ctypes.Structure):
        _fields_ = [
            ("Data1", ctypes.c_ulong),
            ("Data2", ctypes.c_ushort),
            ("Data3", ctypes.c_ushort),
            ("Data4", ctypes.c_ubyte * 8),
        ]

    class POWERBROADCAST_SETTING(ctypes.Structure):
        _fields_ = [
            ("PowerSetting", GUID),
            ("DataLength", wintypes.DWORD),
            ("Data", ctypes.c_ubyte * 4),
        ]

    class WNDCLASSW(ctypes.Structure):
        _fields_ = [
            ("style", wintypes.UINT),
            ("lpfnWndProc", WNDPROC),
            ("cbClsExtra", ctypes.c_int),
            ("cbWndExtra", ctypes.c_int),
            ("hInstance", wintypes.HINSTANCE),
            ("hIcon", wintypes.HANDLE),
            ("hCursor", wintypes.HANDLE),
            ("hbrBackground", wintypes.HANDLE),
            ("lpszMenuName", wintypes.LPCWSTR),
            ("lpszClassName", wintypes.LPCWSTR),
        ]

    # GUID_LIDSWITCH_STATE_CHANGE {BA3E0F4D-B817-4094-A2D1-D56379E6A0F3}
    lid_guid = GUID(
        0xBA3E0F4D,
        0xB817,
        0x4094,
        (ctypes.c_ubyte * 8)(0xA2, 0xD1, 0xD5, 0x63, 0x79, 0xE6, 0xA0, 0xF3),
    )

    WM_POWERBROADCAST = 0x0218
    PBT_POWERSETTINGCHANGE = 0x8013

    user32.DefWindowProcW.argtypes = [
        wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM,
    ]
    user32.DefWindowProcW.restype = LRESULT
    user32.RegisterClassW.argtypes = [ctypes.POINTER(WNDCLASSW)]
    user32.RegisterClassW.restype = wintypes.ATOM
    user32.CreateWindowExW.argtypes = [
        wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
        ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
        wintypes.HWND, wintypes.HMENU, wintypes.HINSTANCE, wintypes.LPVOID,
    ]
    user32.CreateWindowExW.restype = wintypes.HWND
    user32.RegisterPowerSettingNotification.argtypes = [
        wintypes.HANDLE, ctypes.POINTER(GUID), wintypes.DWORD,
    ]
    user32.RegisterPowerSettingNotification.restype = wintypes.HANDLE
    user32.GetMessageW.argtypes = [
        ctypes.POINTER(wintypes.MSG), wintypes.HWND, wintypes.UINT, wintypes.UINT,
    ]
    user32.GetMessageW.restype = ctypes.c_int
    user32.TranslateMessage.argtypes = [ctypes.POINTER(wintypes.MSG)]
    user32.DispatchMessageW.argtypes = [ctypes.POINTER(wintypes.MSG)]
    kernel32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
    kernel32.GetModuleHandleW.restype = wintypes.HMODULE

    def wndproc(hwnd, msg, wparam, lparam):
        if msg == WM_POWERBROADCAST and wparam == PBT_POWERSETTINGCHANGE and lparam:
            ps = ctypes.cast(lparam, ctypes.POINTER(POWERBROADCAST_SETTING)).contents
            if bytes(ps.PowerSetting) == bytes(lid_guid) and ps.DataLength >= 1:
                if ps.Data[0] == 0:  # 0 = lid closed, 1 = lid open
                    on_closed()
            return 1
        return user32.DefWindowProcW(hwnd, msg, wparam, lparam)

    proc = WNDPROC(wndproc)  # keep a reference so it is not garbage collected

    hinst = kernel32.GetModuleHandleW(None)
    wc = WNDCLASSW()
    wc.lpfnWndProc = proc
    wc.hInstance = hinst
    wc.lpszClassName = APP + "LidWindow"
    if not user32.RegisterClassW(ctypes.byref(wc)):
        on_error("RegisterClassW failed (%d)" % ctypes.get_last_error())
        return

    # A normal top-level window that is never shown. (Message-only windows
    # are not guaranteed to get power-setting notifications.)
    hwnd = user32.CreateWindowExW(
        0, wc.lpszClassName, APP, 0, 0, 0, 0, 0, None, None, hinst, None
    )
    if not hwnd:
        on_error("CreateWindowExW failed (%d)" % ctypes.get_last_error())
        return

    DEVICE_NOTIFY_WINDOW_HANDLE = 0
    handle = user32.RegisterPowerSettingNotification(
        hwnd, ctypes.byref(lid_guid), DEVICE_NOTIFY_WINDOW_HANDLE
    )
    if not handle:
        on_error(
            "This PC does not report lid events "
            "(RegisterPowerSettingNotification failed, %d)." % ctypes.get_last_error()
        )
        return

    msg = wintypes.MSG()
    while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
        user32.TranslateMessage(ctypes.byref(msg))
        user32.DispatchMessageW(ctypes.byref(msg))


# --------------------------------------------------------------------------
# Startup registration + single instance (Windows)
# --------------------------------------------------------------------------
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"


def startup_command():
    if getattr(sys, "frozen", False):  # running as the built .exe
        return '"%s"' % sys.executable
    exe = sys.executable
    pyw = os.path.join(os.path.dirname(exe), "pythonw.exe")
    if os.path.exists(pyw):
        exe = pyw
    return '"%s" "%s"' % (exe, os.path.abspath(__file__))


def install_startup():
    import winreg
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_SET_VALUE) as k:
        winreg.SetValueEx(k, APP, 0, winreg.REG_SZ, startup_command())
    print("Will start at login:", startup_command())


def uninstall_startup():
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_SET_VALUE) as k:
            winreg.DeleteValue(k, APP)
        print("Removed from startup.")
    except FileNotFoundError:
        print("Was not in startup.")


def already_running():
    """True if another copy holds the single-instance mutex."""
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateMutexW.restype = ctypes.c_void_p
    kernel32.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_wchar_p]
    kernel32.CreateMutexW(None, False, "Local\\" + APP)
    return ctypes.get_last_error() == 183  # ERROR_ALREADY_EXISTS


# --------------------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser(
        description="Show the normal Windows lock screen when the lid is closed."
    )
    ap.add_argument("--demo", action="store_true", help="lock Windows right now (for testing)")
    ap.add_argument("--install-startup", action="store_true", help="run at login")
    ap.add_argument("--uninstall-startup", action="store_true", help="stop running at login")
    ap.add_argument("--version", action="version", version="%s %s" % (APP, VERSION))
    args = ap.parse_args()

    if not IS_WIN:
        sys.exit("LockScreen-litdown only works on Windows.")

    if args.install_startup:
        install_startup()
        return
    if args.uninstall_startup:
        uninstall_startup()
        return
    if args.demo:
        lock_windows()
        return

    if already_running():
        return

    def on_error(text):
        message_box(text)
        os._exit(1)

    threading.Thread(
        target=watch_lid, args=(lock_windows, on_error), daemon=True
    ).start()
    while True:  # stay alive; the watcher thread does the work
        time.sleep(3600)


if __name__ == "__main__":
    main()
