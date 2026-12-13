"""Windows regression test for dragging the captionless Tk wrapper."""
import sys
import unittest


@unittest.skipUnless(sys.platform == "win32", "Requires the Windows window manager")
class WindowDrag(unittest.TestCase):
    def test_drag_moves_without_resizing_or_repainting_children(self):
        import tkinter as tk
        from vpncheck.windows import bind_window_drag, custom_frame

        window = tk.Tk()
        self.addCleanup(window.destroy)
        window.attributes("-alpha", 0)
        window.resizable(False, False)
        window.geometry("320x160+100+100")
        header = tk.Frame(window)
        header.pack(fill="x")
        label = tk.Label(header, text="VPN Check")
        label.pack(side="left")
        bind_window_drag(header)
        window.update_idletasks()
        custom_frame(window)
        window.update()
        size = window.winfo_width(), window.winfo_height()
        resized = []
        window.bind("<Configure>", lambda e: resized.append(e.widget) if e.widget is not window else None)
        for target in (header, label):
            x, y = window.winfo_rootx(), window.winfo_rooty()
            target.event_generate("<ButtonPress-1>", rootx=x+30, rooty=y+10)
            for dx, dy in [(35, 15), (80, -30), (-20, 45), (0, 0)]:
                target.event_generate("<B1-Motion>", rootx=x+30+dx, rooty=y+10+dy)
                window.update()
                self.assertEqual((window.winfo_rootx(), window.winfo_rooty()), (x+dx, y+dy))
                self.assertEqual((window.winfo_width(), window.winfo_height()), size)
            target.event_generate("<ButtonRelease-1>", rootx=x+30, rooty=y+10)
        self.assertEqual(resized, [])


@unittest.skipUnless(sys.platform == "win32", "Requires the Windows window manager")
class CombinedWindow(unittest.TestCase):
    def test_select_cancel_refresh_and_stop(self):
        import tkinter as tk
        import time
        from unittest.mock import patch
        from vpncheck.controller import Controller
        from vpncheck.model import Result, State
        from vpncheck.modules.dns import DNSReading
        from vpncheck.modules.ipv4 import IPReading
        from vpncheck.processes import Process, ProcessGroup, ProcessSelection
        from vpncheck.ui import Window, ProcessDialog

        root = tk.Tk()
        self.addCleanup(root.destroy)
        root.attributes("-alpha", 0)
        controller = Controller.windows(True)
        window = Window(root, controller, True)
        root.update()
        client = Process(2345, "Another VPN.exe")

        def wait_for(done):
            deadline = time.monotonic() + 3
            while not done() and time.monotonic() < deadline:
                root.update()
                time.sleep(.01)
            self.assertTrue(done())

        def watch(process, stop, progress):
            progress(60)
            if not stop.wait(4):
                raise TimeoutError()
            return Result(State.UNKNOWN, str(process))

        def picker():
            window.start.invoke()
            dialog = root.grab_current()
            self.assertIsInstance(dialog, ProcessDialog)
            dialog.attributes("-alpha", 0)
            root.update()
            return dialog

        ip, dns = controller.checks
        with patch.object(ip, "measure", side_effect=[IPReading(("192.0.2.1",)*2, 2),
                                                    IPReading(("203.0.113.1",)*5, 5)]), \
             patch.object(dns, "measure", side_effect=[DNSReading(2, (), 2, 2), DNSReading(5, (), 0, 5)]), \
             patch("vpncheck.ui.running_processes", return_value=[Process(123, client.name), client]
                   + [Process(7000+i, f"Test-{i}.exe") for i in range(100)]), \
             patch.object(ProcessGroup, "running", side_effect=[False, True, True]), \
             patch.object(controller.trackers, "run", side_effect=watch) as run:
            window.start.invoke()
            wait_for(lambda: not window.busy)
            self.assertTrue(controller.has_baseline)
            picker().close.invoke()
            self.assertFalse(controller.after)
            self.assertFalse(window.busy)
            run.assert_not_called()
            dialog = picker()
            self.assertTrue(dialog.bar.winfo_ismapped())
            dialog.table.yview_moveto(.8)
            dialog.query.set("not found")
            root.update()
            self.assertTrue(dialog.ok.instate(["disabled"]))
            self.assertFalse(dialog.bar.winfo_ismapped())
            dialog.query.set("another")
            root.update()
            self.assertEqual(len(dialog.visible), 1)
            self.assertEqual(dialog.table.yview(), (0., 1.))
            def click_first():
                dialog.table.event_generate("<ButtonPress-1>", x=20, y=14)
                dialog.table.event_generate("<ButtonRelease-1>", x=20, y=14)
                root.update()

            self.assertFalse(dialog.chosen)
            click_first()
            self.assertNotIn("2345", dialog.table.item(dialog.table.selection()[0], "text"))
            self.assertTrue(dialog.ok.instate(["!disabled"]))
            click_first()
            self.assertEqual(dialog.table.selection(), ())
            self.assertTrue(dialog.ok.instate(["disabled"]))
            dialog.query.set("2345")
            root.update()
            click_first()
            dialog.query.set("test-5.exe")
            root.update()
            click_first()
            self.assertEqual(len(dialog.chosen), 2)
            click_first()
            self.assertEqual(dialog.chosen, {client.name.casefold()})
            click_first()
            dialog.query.set("")
            root.update()
            self.assertEqual(len(dialog.table.selection()), 2)
            dialog.ok.invoke()
            self.assertEqual(root.grab_current(), dialog)
            run.assert_not_called()
            dialog.refresh.invoke()
            root.update()
            dialog.ok.invoke()
            wait_for(lambda: window.pending == {"trackers"} and "60" in window.rows["trackers"].status["text"])
            self.assertIsNone(root.grab_current())
            self.assertEqual(run.call_args.args[0], ProcessSelection((
                ProcessGroup(client.name, frozenset({123, 2345})),
                ProcessGroup("Test-5.exe", frozenset({7005})),
            )))
            self.assertEqual(window.rows["ipv4"].address["text"], "203.0.113.1")
            self.assertEqual(window.rows["dns"].status["text"], State.OK.value)
            window.start.invoke()
            wait_for(lambda: not window.busy)
            self.assertEqual(controller.after["trackers"].state, State.UNKNOWN)
            self.assertEqual(controller.after["ipv4"].state, State.OK)
            picker().close.invoke()
            window.reset_btn.invoke()
            self.assertFalse(controller.has_baseline)
