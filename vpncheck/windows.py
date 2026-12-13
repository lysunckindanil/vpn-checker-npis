"""Windows integration shared by the launcher and network modules."""
import ctypes
from ctypes import wintypes
import os
from pathlib import Path
import subprocess
import sys


SYSTEM = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"


def prepare_window(window):
    """Reveal a complete frame after creation or restoration from the taskbar."""
    opacity = window.attributes("-alpha")
    window.attributes("-alpha", 0)

    def present():
        # Tk schedules child widgets' drawing as idle work after WM_PAINT.
        window.update_idletasks()
        if window.winfo_ismapped():
            window.attributes("-alpha", opacity)

    def on_map(event):
        if event.widget is window:
            hwnd = wintypes.HWND(int(window.wm_frame(), 0))
            # RDW_INVALIDATE | RDW_ALLCHILDREN | RDW_UPDATENOW
            ctypes.windll.user32.RedrawWindow(hwnd, None, None, 0x181)
            window.after_idle(present)

    def on_unmap(event):
        if event.widget is window and window.state() == "iconic":
            window.attributes("-alpha", 0)

    window.bind("<Map>", on_map, add=True)
    window.bind("<Unmap>", on_unmap, add=True)


def custom_frame(window):
    """Keep the Tk wrapper, taskbar entry, sizing frame and system menu on Windows."""
    user = ctypes.windll.user32
    hwnd = wintypes.HWND(int(window.wm_frame(), 0))
    GWL_STYLE, WS_CAPTION = -16, 0x00C00000
    style = user.GetWindowLongW(hwnd, GWL_STYLE)
    if not style & WS_CAPTION:
        return
    # Preserve the requested client size when the caption is removed.
    rect = wintypes.RECT()
    user.GetClientRect(hwnd, ctypes.byref(rect))
    style &= ~WS_CAPTION
    user.AdjustWindowRect(ctypes.byref(rect), style, False)
    user.SetWindowLongW(hwnd, GWL_STYLE, style)
    # SWP_FRAMECHANGED | SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE
    user.SetWindowPos(hwnd, None, 0, 0, rect.right - rect.left, rect.bottom - rect.top, 0x36)
    # Keep the resize strip above the header white regardless of the Windows accent.
    DWMWA_WINDOW_CORNER_PREFERENCE, DWMWA_CAPTION_COLOR = 33, 35
    for attribute, value in ((DWMWA_WINDOW_CORNER_PREFERENCE, 2), (DWMWA_CAPTION_COLOR, 0xffffff)):
        setting = ctypes.c_int(value)
        ctypes.windll.dwmapi.DwmSetWindowAttribute(
            hwnd, attribute, ctypes.byref(setting), ctypes.sizeof(setting))


def bind_window_drag(header):
    """Move the fixed-size wrapper without invoking Tk's native sizing loop."""
    user = ctypes.windll.user32
    window = header.winfo_toplevel()
    anchor = None
    # The Tk wrapper still counts the removed caption in WM_GETMINMAXINFO.
    # Never pass the window size back through that calculation while dragging.
    SWP_NOSIZE, SWP_NOZORDER, SWP_NOACTIVATE = 0x01, 0x04, 0x10

    def press(event):
        nonlocal anchor
        hwnd = wintypes.HWND(int(window.wm_frame(), 0))
        rect = wintypes.RECT()
        if user.GetWindowRect(hwnd, ctypes.byref(rect)):
            anchor = hwnd, event.x_root - rect.left, event.y_root - rect.top

    def move(event):
        if anchor is None:
            return
        hwnd, dx, dy = anchor
        user.SetWindowPos(hwnd, None, event.x_root - dx, event.y_root - dy,
                          0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE)

    def release(event):
        nonlocal anchor
        anchor = None

    # Bind only the header and its labels, before adding the window buttons.
    for widget in (header, *header.winfo_children()):
        widget.bind("<ButtonPress-1>", press)
        widget.bind("<B1-Motion>", move)
        widget.bind("<ButtonRelease-1>", release)


def run(args, timeout):
    return subprocess.run(args, capture_output=True, timeout=timeout, check=True,
                          creationflags=subprocess.CREATE_NO_WINDOW).stdout


def elevate():
    if getattr(sys, "frozen", False):
        launcher = os.environ.get("VPNCHECK_LAUNCHER")
        if not launcher:
            return False
        exe = Path(launcher)
        args = ""
    else:
        exe = Path(sys.executable).with_name("pythonw.exe")
        if not exe.exists():
            exe = Path(sys.executable)
        args = subprocess.list2cmdline(["-I", "-S", "-B", str(Path(__file__).resolve().parents[1] / 'app.py')])
    shell = ctypes.windll.shell32.ShellExecuteW
    shell.argtypes = [ctypes.c_void_p] + [ctypes.c_wchar_p] * 4 + [ctypes.c_int]
    shell.restype = ctypes.c_void_p
    result = shell(None, "runas", str(exe), args, str(exe.parent), 1)
    return bool(result and result > 32)
