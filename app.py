"""Windows launcher for VPN Check."""
import ctypes
from pathlib import Path
import sys
import tkinter as tk

FROZEN = getattr(sys, "frozen", False)
if sys.flags.isolated and not FROZEN:
    sys.path.append(str(Path(__file__).resolve().parent))

from vpncheck.controller import Controller
from vpncheck.ui import Window
from vpncheck.windows import elevate


def main():
    ctypes.windll.user32.SetProcessDPIAware()
    admin = bool(ctypes.windll.shell32.IsUserAnAdmin())
    smoke = "--smoke-test" in sys.argv
    ask_admin = "--ask-admin" in sys.argv and not FROZEN
    if not smoke and not admin and ask_admin and elevate():
        return
    root = tk.Tk()
    if smoke:
        root.attributes("-alpha", 0)
    window = Window(root, Controller.windows(admin), admin)
    if smoke:
        root.update()
        ok = tuple(window.rows) == ("ipv4", "dns", "trackers")
        root.destroy()
        raise SystemExit(0 if ok else 1)
    root.mainloop()


if __name__ == "__main__":
    main()
