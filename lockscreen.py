#!/usr/bin/env python3
"""
LockScreen-litdown
==================
When the laptop lid goes DOWN (closes), a full-screen "Locked" screen with a
password box (and a Show password toggle) appears on every monitor. It stays
up, also after the lid is opened again, until the right password is typed.

Windows only (lid detection uses the Win32 power-setting notification
GUID_LIDSWITCH_STATE_CHANGE). No third-party packages needed.

Usage
-----
    python lockscreen.py                 run in the background (waits for lid close)
    python lockscreen.py --set-password  (re)set the unlock password
    python lockscreen.py --demo          lock right now, for testing
    python lockscreen.py --install-startup    start automatically at login
    python lockscreen.py --uninstall-startup

Tip: use pythonw.exe instead of python.exe to run without a console window.

Note: this is an on-top overlay, not a replacement for the Windows lock screen.
For real security keep your normal Windows sign-in enabled too.
"""

import argparse
import base64
import ctypes
import hashlib
import hmac
import json
import os
import queue
import secrets
import sys
import threading
import time
import tkinter as tk
from tkinter import messagebox, simpledialog

APP = "LockScreenLidDown"
VERSION = "dev"  # replaced with the release version by the GitHub workflow
IS_WIN = sys.platform == "win32"

CONFIG_DIR = os.path.join(
    os.environ.get("APPDATA") or os.path.expanduser("~/.config"), APP
)
CONFIG_FILE = os.path.join(CONFIG_DIR, "config.json")

PBKDF2_ROUNDS = 200_000


# --------------------------------------------------------------------------
# Password storage (salted PBKDF2 hash, never the plain password)
# --------------------------------------------------------------------------
def load_config():
    try:
        with open(CONFIG_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def save_config(cfg):
    os.makedirs(CONFIG_DIR, exist_ok=True)
    with open(CONFIG_FILE, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2)


def make_hash(password, salt=None):
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, PBKDF2_ROUNDS
    )
    return {
        "salt": base64.b64encode(salt).decode(),
        "hash": base64.b64encode(digest).decode(),
        "rounds": PBKDF2_ROUNDS,
    }


def check_password(cfg, password):
    try:
        salt = base64.b64decode(cfg["salt"])
        expected = base64.b64decode(cfg["hash"])
        rounds = int(cfg.get("rounds", PBKDF2_ROUNDS))
    except (KeyError, ValueError):
        return False
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, rounds)
    return hmac.compare_digest(digest, expected)


def ensure_password(root, force=False):
    cfg = load_config()
    if cfg.get("hash") and not force:
        return cfg
    while True:
        p1 = simpledialog.askstring(
            APP, "Choose the lock-screen password:", show="•", parent=root
        )
        if p1 is None:
            sys.exit(0)
        if not p1:
            continue
        p2 = simpledialog.askstring(
            APP, "Repeat the password:", show="•", parent=root
        )
        if p2 is None:
            sys.exit(0)
        if p1 == p2:
            break
        messagebox.showerror(APP, "The passwords did not match. Try again.", parent=root)
    cfg.update(make_hash(p1))
    save_config(cfg)
    return cfg


# --------------------------------------------------------------------------
# Lid watcher (Windows): hidden window + RegisterPowerSettingNotification
# --------------------------------------------------------------------------
class LidWatcher(threading.Thread):
    """Puts ("lid", "closed") / ("lid", "open") / ("error", text) on `events`."""

    def __init__(self, events):
        super().__init__(daemon=True)
        self.events = events

    def run(self):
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

        events = self.events

        def wndproc(hwnd, msg, wparam, lparam):
            if msg == WM_POWERBROADCAST and wparam == PBT_POWERSETTINGCHANGE and lparam:
                ps = ctypes.cast(lparam, ctypes.POINTER(POWERBROADCAST_SETTING)).contents
                if bytes(ps.PowerSetting) == bytes(lid_guid) and ps.DataLength >= 1:
                    # 0 = lid closed, 1 = lid open
                    events.put(("lid", "closed" if ps.Data[0] == 0 else "open"))
                return 1
            return user32.DefWindowProcW(hwnd, msg, wparam, lparam)

        proc = WNDPROC(wndproc)  # keep a reference so it is not garbage collected

        hinst = kernel32.GetModuleHandleW(None)
        wc = WNDCLASSW()
        wc.lpfnWndProc = proc
        wc.hInstance = hinst
        wc.lpszClassName = APP + "LidWindow"
        if not user32.RegisterClassW(ctypes.byref(wc)):
            events.put(("error", "RegisterClassW failed (%d)" % ctypes.get_last_error()))
            return

        # A normal top-level window that is never shown. (Message-only windows
        # are not guaranteed to get power-setting notifications.)
        hwnd = user32.CreateWindowExW(
            0, wc.lpszClassName, APP, 0, 0, 0, 0, 0, None, None, hinst, None
        )
        if not hwnd:
            events.put(("error", "CreateWindowExW failed (%d)" % ctypes.get_last_error()))
            return

        DEVICE_NOTIFY_WINDOW_HANDLE = 0
        handle = user32.RegisterPowerSettingNotification(
            hwnd, ctypes.byref(lid_guid), DEVICE_NOTIFY_WINDOW_HANDLE
        )
        if not handle:
            events.put((
                "error",
                "This PC does not report lid events "
                "(RegisterPowerSettingNotification failed, %d)." % ctypes.get_last_error(),
            ))
            return

        msg = wintypes.MSG()
        while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
            user32.TranslateMessage(ctypes.byref(msg))
            user32.DispatchMessageW(ctypes.byref(msg))


# --------------------------------------------------------------------------
# The lock screen
# --------------------------------------------------------------------------
BG = "#0b0b12"
FG = "#f2f2f7"
MUTED = "#8b8b9c"
ACCENT = "#ff6fa8"
ERR = "#ff5c6c"


def virtual_screen(root):
    """x, y, width, height of the rectangle covering all monitors."""
    if IS_WIN:
        gm = ctypes.windll.user32.GetSystemMetrics
        return gm(76), gm(77), gm(78), gm(79)  # SM_*VIRTUALSCREEN
    return 0, 0, root.winfo_screenwidth(), root.winfo_screenheight()


class LockScreen:
    def __init__(self, root, cfg):
        self.root = root
        self.cfg = cfg
        self.win = None
        self.entry = None
        self.attempts = 0
        self.blocked_until = 0.0
        self.locked_at = None

    @property
    def active(self):
        return self.win is not None

    # -- build ------------------------------------------------------------
    def show(self):
        if self.active:
            return
        self.locked_at = time.strftime("%H:%M")
        self.attempts = 0
        self.blocked_until = 0.0

        vx, vy, vw, vh = virtual_screen(self.root)
        w = tk.Toplevel(self.root)
        self.win = w
        w.configure(bg=BG, cursor="arrow")
        w.overrideredirect(True)
        w.geometry("%dx%d%+d%+d" % (vw, vh, vx, vy))
        w.attributes("-topmost", True)
        w.protocol("WM_DELETE_WINDOW", lambda: None)
        w.bind("<Alt-F4>", lambda e: "break")
        w.bind("<Escape>", lambda e: "break")

        # Centre the box on the primary monitor (which sits at 0,0).
        pw, ph = self.root.winfo_screenwidth(), self.root.winfo_screenheight()
        box = tk.Frame(w, bg=BG)
        box.place(x=-vx + pw // 2, y=-vy + ph // 2, anchor="center")

        tk.Label(box, text="\U0001F512", bg=BG, fg=ACCENT, font=("Segoe UI Emoji", 48)).pack()
        tk.Label(box, text="Locked", bg=BG, fg=FG, font=("Segoe UI", 54, "bold")).pack(pady=(0, 4))
        self.clock = tk.Label(box, text="", bg=BG, fg=MUTED, font=("Segoe UI", 16))
        self.clock.pack(pady=(0, 24))

        self.var = tk.StringVar()
        self.entry = tk.Entry(
            box, textvariable=self.var, show="•", width=24, justify="center",
            font=("Segoe UI", 18), bg="#1a1a26", fg=FG, insertbackground=FG,
            relief="flat", highlightthickness=2, highlightbackground="#2b2b3d",
            highlightcolor=ACCENT,
        )
        self.entry.pack(ipady=8)
        self.entry.bind("<Return>", lambda e: self.try_unlock())

        self.show_var = tk.BooleanVar(value=False)
        tk.Checkbutton(
            box, text="Show password", variable=self.show_var, command=self._toggle_show,
            bg=BG, fg=MUTED, selectcolor="#1a1a26", activebackground=BG,
            activeforeground=FG, font=("Segoe UI", 11), highlightthickness=0, bd=0,
        ).pack(pady=(10, 0))

        tk.Button(
            box, text="Unlock", command=self.try_unlock, bg=ACCENT, fg="#150812",
            activebackground="#ff8fbb", relief="flat", font=("Segoe UI", 13, "bold"),
            padx=28, pady=6, cursor="hand2", bd=0,
        ).pack(pady=(16, 8))

        self.status = tk.Label(box, text="", bg=BG, fg=ERR, font=("Segoe UI", 12))
        self.status.pack()

        self._tick()
        self._keep_front()
        w.after(50, self._grab_focus)

    def _toggle_show(self):
        self.entry.config(show="" if self.show_var.get() else "•")

    # -- behaviour --------------------------------------------------------
    def _tick(self):
        if not self.active:
            return
        self.clock.config(
            text="%s   •   locked at %s" % (time.strftime("%H:%M"), self.locked_at)
        )
        self.win.after(1000, self._tick)

    def _grab_focus(self):
        if not self.active:
            return
        try:
            self.win.lift()
            self.win.focus_force()
            self.entry.focus_force()
        except tk.TclError:
            pass

    def _keep_front(self):
        """Keep the overlay above everything and the cursor in the box."""
        if not self.active:
            return
        try:
            self.win.attributes("-topmost", True)
            self.win.lift()
            if self.win.focus_get() is None:
                self.entry.focus_force()
        except tk.TclError:
            pass
        self.win.after(500, self._keep_front)

    def try_unlock(self):
        wait = self.blocked_until - time.time()
        if wait > 0:
            self.status.config(text="Too many attempts - wait %d s" % int(wait + 0.99))
            return
        if check_password(self.cfg, self.var.get()):
            self.hide()
            return
        self.attempts += 1
        self.var.set("")
        if self.attempts >= 3:
            delay = min(30, 2 ** (self.attempts - 2))
            self.blocked_until = time.time() + delay
            self.status.config(text="Wrong password - wait %d s" % delay)
        else:
            self.status.config(text="Wrong password")
        self.entry.focus_force()

    def hide(self):
        w, self.win = self.win, None
        if w is not None:
            w.destroy()


# --------------------------------------------------------------------------
# Startup registration (Windows)
# --------------------------------------------------------------------------
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"


def startup_command():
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
    if not IS_WIN:
        return False
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateMutexW.restype = ctypes.c_void_p
    kernel32.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_wchar_p]
    kernel32.CreateMutexW(None, False, "Local\\" + APP)
    return ctypes.get_last_error() == 183  # ERROR_ALREADY_EXISTS


# --------------------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser(description="Show a locked screen when the lid is closed.")
    ap.add_argument("--set-password", action="store_true", help="set / change the password")
    ap.add_argument("--demo", action="store_true", help="lock immediately (for testing)")
    ap.add_argument("--install-startup", action="store_true", help="run at login")
    ap.add_argument("--uninstall-startup", action="store_true", help="stop running at login")
    ap.add_argument("--version", action="version", version="%s %s" % (APP, VERSION))
    args = ap.parse_args()

    if args.install_startup or args.uninstall_startup:
        if not IS_WIN:
            sys.exit("Startup registration is Windows only.")
        (install_startup if args.install_startup else uninstall_startup)()
        return

    if not IS_WIN and not args.demo:
        sys.exit("Lid detection is Windows only. Use --demo to preview the lock screen.")

    if IS_WIN:
        try:  # crisp text + correct monitor sizes on high-DPI screens
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            pass
        if not args.set_password and already_running():
            return

    root = tk.Tk()
    root.withdraw()

    cfg = ensure_password(root, force=args.set_password)
    if args.set_password:
        messagebox.showinfo(APP, "Password saved.", parent=root)
        return

    lock = LockScreen(root, cfg)
    events = queue.Queue()
    if IS_WIN:
        LidWatcher(events).start()

    warned = [False]

    def poll():
        try:
            while True:
                kind, value = events.get_nowait()
                if kind == "lid" and value == "closed":
                    lock.show()
                elif kind == "error" and not warned[0]:
                    warned[0] = True
                    messagebox.showerror(APP, value, parent=root)
        except queue.Empty:
            pass
        root.after(100, poll)

    if args.demo:
        lock.show()
    poll()
    root.mainloop()


if __name__ == "__main__":
    main()
