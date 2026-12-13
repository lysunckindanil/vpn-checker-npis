"""Tk presentation layer. All network calls run in background workers."""
import queue
import threading
import tkinter as tk
from tkinter import ttk

from .controller import Controller
from .model import Result, State
from .processes import ProcessSelection, group_processes, running_processes
from .windows import bind_window_drag, custom_frame, elevate, prepare_window


WHITE, INK, DIM, RULE = "#ffffff", "#142440", "#506481", "#e0e7f0"
BLUE, WASH = "#1559cf", "#eff5ff"
COLORS = {
    State.OK: "#087353", State.READY: "#087353", State.LEAK: "#b5342c",
    State.UNKNOWN: "#97520a", State.LIMITED: "#97520a", State.ERROR: "#b5342c",
    State.CONTACT: "#97520a",
}
ICONS = {
    "unchecked": '<rect x="2.5" y="2.5" width="19" height="19" rx="5" stroke="#a6b9d3"/>',
    "checked": '<rect x="1.5" y="1.5" width="21" height="21" rx="5.5" fill="#1559cf" stroke="none"/>'
               '<path d="m6.7 12.2 3.5 3.5 7.2-7.5" stroke="white" stroke-width="2.5"/>',
    "search": '<circle cx="10" cy="10" r="7"/><path d="m15 15 6 6"/>',
    "refresh": '<path d="M20 10a8 8 0 1 0-1 6M20 4v6h-6"/>',
    "app": '<path fill="#1559cf" stroke="none" d="M12 1 22 5v6q0 8-10 12Q2 19 2 11V5Z"/>'
           '<path stroke="white" d="m7.5 12 3 3 6-6"/>',
    "ipv4": '<circle cx="12" cy="12" r="9.5"/><ellipse cx="12" cy="12" rx="4.3" ry="9.5"/>'
            '<path d="M3 9h18M3 15h18"/>',
    "dns": '<rect x="3" y="3" width="18" height="7" rx="2"/>'
           '<rect x="3" y="14" width="18" height="7" rx="2"/><path d="M7 6.5h1M7 17.5h1"/>',
    "pulse": '<path d="M1 12h5l4-9 4 18 4-9h5"/>',
    "trackers": '<circle cx="5" cy="12" r="3"/><circle cx="18" cy="5" r="3"/>'
                '<circle cx="18" cy="19" r="3"/><path d="m8 11 7-5M8 13l7 5"/>',
    "minimize": '<path d="M5 12h14"/>',
    "close": '<path d="m5 5 14 14M19 5 5 19"/>',
    "help": '<circle cx="12" cy="12" r="9.5"/>'
            '<path d="M9 9a3 3 0 1 1 4.7 2.5Q12 12.5 12 14M12 17v.1"/>',
}


def px(parent, n):
    return round(parent.winfo_fpixels("1i") * n / 96)


def icon(parent, name, size, color=BLUE):
    if tk.TkVersion < 9:
        return None
    shape = ICONS.get(name, ICONS["pulse"])
    n = px(parent, size)
    svg = (f'<svg width="{n}" height="{n}" viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg">'
           f'<g fill="none" stroke="{color}" stroke-width="1.8" stroke-linejoin="round" '
           f'stroke-linecap="round">{shape}</g></svg>')
    return tk.PhotoImage(master=parent, data=svg, format="svg")


def checkbox_image(parent, checked):
    image = icon(parent, "checked" if checked else "unchecked", 22)
    if image:
        return image
    # Tk 8.6 has no SVG decoder. Scale the box and tick with the screen DPI.
    size = px(parent, 20)
    image = tk.PhotoImage(master=parent, width=size, height=size)
    image.put(BLUE if checked else "#a6b9d3", to=(1, 1, size-1, size-1))
    if not checked:
        image.put(WHITE, to=(2, 2, size-2, size-2))
    else:
        for x in range(size//4, 3*size//4 + 1):
            y = round(size*.65 - abs(x-size*.42))
            image.put(WHITE, to=(x, y-1, x+1, y+max(1, size//12)))
    return image


def text(parent, value="", size=10, color=INK, weight=False, **options):
    return tk.Label(parent, text=value, fg=color, bg=parent["bg"], anchor="w",
                    font=("Segoe UI", size, "bold" if weight else "normal"),
                    justify="left", bd=0, padx=0, pady=0, **options)


def rule(parent):
    tk.Frame(parent, height=1, bg=RULE).pack(fill="x")


def rounded_tile(root, radius, fill, outline, span=180):
    """Keep the corners fixed and cover a typical button in one tile."""
    # ttk repeats the centre and edges instead of stretching them. A 1x1 centre
    # needs thousands of separate image draws on every expose on Windows.
    border = radius + 2
    width = 2 * border + px(root, span)
    height = 2 * border + px(root, 24)
    if tk.TkVersion >= 9:
        svg = (f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}">'
               f'<rect x="1" y="1" width="{width-2}" height="{height-2}" rx="{radius}" '
               f'fill="{fill}" stroke="{outline}" stroke-width="1.5"/></svg>')
        return tk.PhotoImage(master=root, data=svg, format="svg")
    image = tk.PhotoImage(master=root, width=width, height=height)
    for y in range(height):
        dy = max(0, radius - min(y, height - 1 - y))
        dx = int((radius**2 - dy**2) ** .5)
        image.put(outline, to=(radius-dx, y, width-radius+dx, y+1))
        if dy < radius:
            image.put(fill, to=(radius-dx+1, y, width-radius+dx-1, y+1))
    return image


def setup_buttons(root):
    style = ttk.Style(root)
    # Styles belong to the Tk interpreter. Keep their nine-slice images alive with it.
    root.button_images = []
    for kind, bg, hover, pressed, fg, radius, padding in (
        ("Primary", BLUE, "#104cbb", "#0a3f9c", WHITE, 13, (20, 11)),
        ("Secondary", WASH, "#dceaff", "#cbdfff", BLUE, 11, (13, 8)),
        ("Compact", WASH, "#dceaff", "#cbdfff", BLUE, 10, (12, 5)),
        ("Help", WHITE, WASH, "#dceaff", BLUE, 11, (6, 6)),
        ("Minimize", WHITE, "#edf1f7", "#dae2ed", INK, 10, (11, 9)),
        ("Close", WHITE, "#ffe4e4", "#ffc9c9", INK, 10, (11, 9)),
    ):
        r = px(root, radius)
        name = f"{kind}.TButton"
        element = kind + ".surface"
        def tile(color, edge=None):
            image = rounded_tile(root, r, color, edge or color)
            root.button_images.append(image)
            return image
        style.element_create(element, "image", tile(bg), ("disabled", tile("#eef2f7")),
                             ("pressed", tile(pressed)), ("active", tile(hover)),
                             ("focus", "!alternate", tile(bg, INK)), border=r+2, padding=0, width=0, height=0,
                             sticky="nsew")
        style.layout(name, [(element, {"sticky": "nsew", "children": [
            ("Button.padding", {"sticky": "nsew", "children": [
                ("Button.label", {"sticky": "nsew"})]})]})])
        style.configure(name, anchor="center", background=WHITE, foreground=fg, width=0,
                        font=("Segoe UI Semibold", 11 if kind == "Primary" else 10),
                        padding=tuple(px(root, i) for i in padding))
        style.map(name, foreground=[("disabled", DIM), ("!disabled", fg)])
    setup_picker(root, style)


def setup_picker(root, style):
    def image(radius, fill, edge, span=180):
        tile = rounded_tile(root, px(root, radius), fill, edge, span)
        root.button_images.append(tile)
        return tile

    style.element_create("Picker.border", "image", image(11, WHITE, RULE),
                         ("focus", image(11, WHITE, BLUE)), border=px(root, 13),
                         padding=0, width=0, height=0, sticky="nsew")
    style.layout("Picker.TFrame", [("Picker.border", {"sticky": "nsew"})])
    style.configure("Picker.TFrame", background=WHITE)
    style.layout("Process.Treeview", [("Treeview.treearea", {"sticky": "nsew"})])
    style.layout("Process.Treeview.Item", [("Treeitem.padding", {"sticky": "nswe", "children": [
        ("Treeitem.image", {"side": "left", "sticky": ""}),
        ("Treeitem.text", {"sticky": "nswe"})]})])
    style.configure("Process.Treeview.Item", padding=(px(root, 9), 0))
    style.configure("Process.Treeview", font=("Segoe UI", 11), rowheight=px(root, 35),
                    foreground=INK, background=WHITE, fieldbackground=WHITE)
    style.map("Process.Treeview", background=[("selected", WASH)], foreground=[("selected", BLUE)])

    name = "Picker.Vertical.TScrollbar"
    style.element_create("Picker.Vertical.Scrollbar.trough", "from", "clam", "Vertical.Scrollbar.trough")
    style.element_create("Picker.Vertical.Scrollbar.thumb", "image",
                         image(3, "#b1c4e0", "#b1c4e0", 0),
                         ("pressed", image(3, BLUE, BLUE, 0)),
                         ("active", image(3, "#7398cf", "#7398cf", 0)),
                         border=px(root, 4), sticky="nsew")
    style.layout(name, [("Picker.Vertical.Scrollbar.trough", {"sticky": "ns", "children": [
        ("Picker.Vertical.Scrollbar.thumb", {"expand": True, "sticky": "ns"})]})])
    style.configure(name, troughcolor=WHITE, bordercolor=WHITE, gripcount=0, arrowsize=px(root, 10))


class Action(ttk.Button):
    def __init__(self, parent, title, command, primary=False, image=None, kind="Secondary"):
        self.image = image
        if primary:
            kind = "Primary"
        compound = "image" if image and kind in ("Close", "Minimize", "Help") else "left"
        super().__init__(parent, text=title, command=command, style=kind + ".TButton",
                         cursor="hand2", image=image or "", compound=compound, takefocus=True)
        self.bind("<Return>", self.enter)
        # A mouse click can regain focus after a modal dialog closes. Only draw
        # a keyboard ring when navigating via Tab, including Shift+Tab.
        self.bind("<ButtonPress-1>", lambda _: self.state(["alternate"]), add=True)
        self.winfo_toplevel().bind("<KeyPress-Tab>", lambda _: self.state(["!alternate"]), add=True)

    def enter(self, _):
        self.invoke()
        return "break"

    def enable(self, active):
        self.configure(state="normal" if active else "disabled", cursor="hand2" if active else "")


def window_controls(head, window, minimize=False):
    bind_window_drag(head)
    close = icon(head, "close", 18, INK)
    window.close_button = Action(head, "Закрыть" if close else "×", window.destroy,
                                 image=close, kind="Close")
    window.close_button.pack(side="right")
    if minimize:
        minus = icon(head, "minimize", 18, INK)
        window.min_button = Action(head, "Свернуть" if minus else "−", window.iconify,
                                   image=minus, kind="Minimize")
        window.min_button.pack(side="right", padx=px(window, 3))


class Dialog(tk.Toplevel):
    def __init__(self, parent, title):
        super().__init__(parent, bg=WHITE)
        self.withdraw()
        self.transient(parent)
        self.title(title)
        self.resizable(False, False)
        prepare_window(self)
        self.bind("<Escape>", lambda _: self.destroy())
        self.body = tk.Frame(self, bg=WHITE, padx=px(self, 26), pady=px(self, 22))
        self.body.pack(fill="both", expand=True)
        head = tk.Frame(self.body, bg=WHITE)
        head.pack(fill="x", pady=(0, px(self, 10)))
        text(head, title, 16, weight=True).pack(side="left")
        window_controls(head, self)
        self.actions = tk.Frame(self.body, bg=WHITE)
        self.actions.pack(side="bottom", fill="x", pady=(px(self, 20), 0))
        self.close = Action(self.actions, "Закрыть", self.destroy)
        self.close.pack(side="right")

    def show(self):
        self.update_idletasks()
        w = max(self.winfo_reqwidth(), px(self, 536))
        h = self.winfo_reqheight()
        x = self.master.winfo_rootx() + (self.master.winfo_width()-w)//2
        y = self.master.winfo_rooty() + (self.master.winfo_height()-h)//2
        self.geometry(f"{w}x{h}+{max(x, 0)}+{max(y, 30)}")
        self.update_idletasks()
        custom_frame(self)
        self.deiconify()
        self.grab_set()
        self.focus_set()


class ServiceRow:
    """A diagnostic service always shows its response."""
    def __init__(self, parent, title, key):
        line = tk.Frame(parent, bg=WHITE, pady=px(parent, 12))
        line.pack(fill="x")
        line.columnconfigure(1, weight=1)
        self.image = icon(line, key, 23)
        if self.image:
            text(line, image=self.image).grid(row=0, column=0, rowspan=2, padx=(0, px(line, 15)))
        text(line, title, 11, weight=True).grid(row=0, column=1, sticky="w")
        self.status = text(line, "", 10, DIM, True)
        self.status.grid(row=0, column=2, sticky="e")
        self.note = text(line, color=DIM, wraplength=px(line, 416), height=2)
        self.note.grid(row=1, column=1, columnspan=2, sticky="w", pady=(px(line, 4), 0))

    def put(self, title, note, color=DIM):
        self.status.configure(text=title, fg=color)
        self.note.configure(text=note)


class HelpButton(Action):
    def __init__(self, parent, title, command):
        image = icon(parent, "help", 18, DIM)
        super().__init__(parent, f"Подробнее о проверке «{title}»" if image else "?",
                         command, image=image, kind="Help")
        self.tip = self.timer = None
        self.bind("<Enter>", self.schedule_tip)
        for event in ("<Leave>", "<ButtonPress-1>", "<KeyPress>", "<Unmap>", "<Destroy>"):
            self.bind(event, self.hide_tip, add=True)

    def schedule_tip(self, _):
        self.hide_tip()
        self.timer = self.after(450, self.show_tip)

    def show_tip(self):
        self.timer = None
        if not self.winfo_viewable() or self.grab_current():
            return
        self.tip = tk.Toplevel(self, bg=INK)
        self.tip.withdraw()
        self.tip.overrideredirect(True)
        text(self.tip, "Подробнее", 9, WHITE).pack(padx=px(self, 9), pady=px(self, 4))
        self.tip.geometry(f"+{self.winfo_rootx()}+{self.winfo_rooty()+self.winfo_height()+3}")
        self.tip.deiconify()

    def hide_tip(self, _=None):
        if self.timer is not None:
            self.after_cancel(self.timer)
            self.timer = None
        if self.tip is not None:
            self.tip.destroy()
            self.tip = None


class CheckRow:
    def __init__(self, parent, check):
        self.check = check
        self.popup = None
        line = self.frame = tk.Frame(parent, bg=WHITE, pady=px(parent, 12))
        line.pack(fill="x", expand=True)
        heading = tk.Frame(line, bg=WHITE)
        heading.pack(fill="x")
        self.image = icon(line, check.key, 24)
        if self.image:
            text(heading, image=self.image).pack(side="left", padx=(0, px(line, 10)))
        text(heading, check.title, 11, weight=True).pack(side="left")
        self.details = HelpButton(heading, check.title, self.open_details)
        self.details.pack(side="left", padx=(px(line, 2), 0))
        self.status = text(heading, size=10, color=DIM, weight=True)
        self.status.pack(side="right")
        self.address = text(line, wraplength=px(line, 345))
        self.address.configure(font=("Consolas", 12, "bold"))
        self.note = check.description
        self.actions = tk.Frame(line, bg=WHITE)
        self.actions.pack(fill="x")

    def open_details(self):
        self.details.hide_tip()
        self.popup = DetailsDialog(self.frame.winfo_toplevel(), self)

    def put(self, title, note, color=DIM, values=()):
        self.status.configure(text=title, fg=color)
        self.note = note
        self.address.configure(text=", ".join(values))
        if values:
            if not self.address.winfo_manager():
                self.address.pack(before=self.actions, fill="x", pady=(px(self.frame, 5), 0))
        else:
            self.address.pack_forget()
        if self.popup and self.popup.winfo_exists():
            self.popup.refresh(self)


class CheckList(tk.Frame):
    """Let long explanations scroll without pushing the main action off screen."""
    def __init__(self, parent, margin):
        super().__init__(parent, bg=WHITE)
        self.canvas = tk.Canvas(self, bg=WHITE, highlightthickness=0, bd=0, width=1, height=1)
        self.canvas.pack(side="left", fill="both", expand=True)
        self.bar = ttk.Scrollbar(self, command=self.canvas.yview)
        self.canvas.configure(yscrollcommand=self.bar.set)
        self.body = tk.Frame(self.canvas, bg=WHITE, padx=margin)
        self.item = self.canvas.create_window(0, 0, anchor="nw", window=self.body)
        self.canvas.bind("<Configure>", self.layout)
        self.body.bind("<Configure>", self.layout)
        parent.winfo_toplevel().bind("<MouseWheel>", self.wheel, add=True)

    def layout(self, event=None):
        w, h = self.canvas.winfo_width(), self.canvas.winfo_height()
        height = self.body.winfo_reqheight()
        self.canvas.itemconfigure(self.item, width=w, height=max(h, height))
        self.canvas.configure(scrollregion=(0, 0, w, height))
        if height > h and not self.bar.winfo_manager():
            self.bar.pack(side="right", fill="y")
        elif height <= h and self.bar.winfo_manager():
            self.bar.pack_forget()

    def wheel(self, event):
        if self.bar.winfo_manager():
            self.canvas.yview_scroll(-1 if event.delta > 0 else 1, "units")


class DetailsDialog(Dialog):
    """Show the current reading and the same help for each measurement state."""
    def __init__(self, parent, row):
        super().__init__(parent, row.check.title)
        rule(self.body)
        self.content = CheckList(self.body, 0)
        self.content.pack(fill="both", expand=True)
        body = self.content.body
        wrap = px(self, 456)
        self.status = text(body, size=11, weight=True)
        self.status.pack(fill="x", pady=(px(self, 12), 3))
        self.summary = text(body, wraplength=wrap)
        self.summary.pack(fill="x", pady=(0, px(self, 14)))
        rule(body)
        for heading, paragraph in row.check.help_sections:
            text(body, heading, 10, weight=True).pack(fill="x", pady=(px(self, 12), 2))
            text(body, paragraph, color=DIM, wraplength=wrap).pack(fill="x")
        self.refresh(row)
        self.update_idletasks()
        available = int(self.winfo_screenheight() * .82) - px(self, 165)
        self.content.canvas.configure(height=min(body.winfo_reqheight(), max(px(self, 120), available)))
        self.show()

    def refresh(self, row):
        self.status.configure(text=row.status["text"], fg=row.status["fg"])
        self.summary.configure(text="\n".join(filter(None, (row.address["text"], row.note))))
        self.content.after_idle(self.content.layout)


class HealthDialog(Dialog):
    def __init__(self, window):
        super().__init__(window.root, "Диагностика")
        self.rows = {}
        for check in window.controller.checks:
            rule(self.body)
            row = ServiceRow(self.body, check.service, check.key)
            self.rows[check.key] = row
        rule(self.body)
        self.again = Action(self.actions, "Проверить ещё раз", lambda: window.diagnose(self), True)
        self.again.pack(side="left")
        self.waiting()
        self.show()

    def waiting(self):
        self.again.enable(False)
        for row in self.rows.values():
            row.put("Проверяем…", "Ждём ответа.")

    def finish(self, results):
        for key, result in results.items():
            self.rows[key].put(result.state.value, result.note, COLORS[result.state])
        self.again.enable(True)


class ProcessDialog(Dialog):
    def __init__(self, window):
        super().__init__(window.root, "Выберите процессы VPN-клиента")
        self.window = window
        self.visible = {}
        self.chosen = set()
        self.hovered = None
        self.boxes = (checkbox_image(self, False), checkbox_image(self, True))
        search = tk.Frame(self.body, bg=WHITE)
        search.pack(fill="x", pady=(px(self, 5), px(self, 12)))
        refresh = icon(search, "refresh", 16)
        self.refresh = Action(search, "  Обновить" if refresh else "Обновить", self.reload, image=refresh)
        self.refresh.pack(side="right", padx=(px(self, 10), 0), fill="y")
        field = ttk.Frame(search, style="Picker.TFrame", padding=(px(self, 12), px(self, 9)))
        field.pack(fill="x", expand=True)
        self.glass = icon(field, "search", 17, DIM)
        if self.glass:
            tk.Label(field, image=self.glass, bg=WHITE, bd=0).pack(side="left", padx=(0, px(self, 8)))
        self.query = tk.StringVar(self)
        self.search = tk.Entry(field, textvariable=self.query, font=("Segoe UI", 11), bg=WHITE,
                               fg=INK, insertbackground=BLUE, bd=0, highlightthickness=0)
        self.search.pack(fill="x", expand=True)
        self.placeholder = text(self.search, "Поиск по имени", 11, DIM)
        self.placeholder.bind("<Button-1>", lambda _: self.search.focus_set())
        self.search.bind("<FocusIn>", lambda _: field.state(["focus"]))
        self.search.bind("<FocusOut>", lambda _: field.state(["!focus"]))

        table = ttk.Frame(self.body, style="Picker.TFrame", padding=px(self, 8))
        table.pack(fill="x")
        height = max(4, min(8, (self.winfo_screenheight() - px(self, 300)) // px(self, 35)))
        self.table = ttk.Treeview(table, show="tree", selectmode="none", height=height,
                                  style="Process.Treeview", takefocus=True, cursor="hand2")
        self.table.column("#0", width=px(self, 431))
        self.table.tag_configure("hover", background="#f6f9fe")
        self.bar = ttk.Scrollbar(table, command=self.table.yview, style="Picker.Vertical.TScrollbar")
        self.table.configure(yscrollcommand=self.scroll)
        self.table.pack(side="left", fill="both", expand=True)
        self.hint = text(self.body, color=DIM)
        self.close.configure(text="Отмена")
        self.ok = Action(self.actions, "ОК", self.accept, True)
        self.ok.pack(side="left")
        self.count = text(self.actions, color=DIM, wraplength=px(self, 250))
        self.count.pack(side="left", padx=px(self, 14))
        self.query.trace_add("write", self.filter)
        self.table.bind("<ButtonPress-1>", self.toggle)
        self.table.bind("<space>", self.toggle)
        self.table.bind("<Up>", lambda event: self.move(-1))
        self.table.bind("<Down>", lambda event: self.move(1))
        self.table.bind("<Motion>", self.hover)
        self.table.bind("<Leave>", lambda _: self.hover(None))
        self.search.bind("<Down>", self.focus_list)
        self.bind("<Return>", lambda _: self.ok.invoke())
        self.reload()
        self.show()
        self.search.focus_set()

    def scroll(self, first, last):
        self.bar.set(first, last)
        if float(last) - float(first) < 1:
            if not self.bar.winfo_manager():
                self.bar.pack(side="right", fill="y", padx=(px(self, 6), 0))
        else:
            self.bar.pack_forget()

    def hover(self, event):
        self.hover_row(self.table.identify_row(event.y) if event else None)

    def hover_row(self, row):
        if row == self.hovered:
            return
        if self.hovered:
            self.table.item(self.hovered, tags=())
        self.hovered = row
        if row:
            self.table.item(row, tags=("hover",))

    def update_count(self):
        count = len(self.chosen)
        self.ok.enable(bool(count))
        self.count.configure(text=f"Выбрано процессов — {count}" if count else "", fg=DIM)

    def toggle(self, event):
        row = self.table.identify_row(event.y) if event.num == 1 else self.table.focus()
        if row in self.visible:
            self.table.focus_set()
            self.table.focus(row)
            key = self.visible[row].name.casefold()
            self.chosen.symmetric_difference_update({key})
            self.table.item(row, image=self.boxes[key in self.chosen])
            self.table.selection_toggle(row)
            self.update_count()
        return "break"

    def move(self, step):
        row = self.table.focus()
        if not row:
            return self.focus_list(None)
        target = self.table.next(row) if step > 0 else self.table.prev(row)
        if target:
            self.table.focus(target)
            self.table.see(target)
            self.hover_row(target)
        return "break"

    def reload(self):
        try:
            self.items = group_processes(running_processes())
        except OSError:
            self.items = []
        self.chosen.intersection_update(item.name.casefold() for item in self.items)
        self.filter()

    def filter(self, *_):
        term = self.query.get().strip().casefold()
        if self.query.get():
            self.placeholder.place_forget()
        else:
            self.placeholder.place(x=3, rely=.5, anchor="w")
        self.update_count()
        self.hovered = None
        self.table.delete(*self.table.get_children())
        self.visible = {}
        for item in self.items:
            if not item.matches(term):
                continue
            checked = item.name.casefold() in self.chosen
            row = self.table.insert("", "end", text="  " + item.name, image=self.boxes[checked])
            if checked:
                self.table.selection_add(row)
            self.visible[row] = item
        self.table.yview_moveto(0)
        self.hint.place_forget()
        if not self.visible:
            message = "Ничего не найдено" if self.items else "Список недоступен. Нажмите «Обновить»."
            self.hint.configure(text=message, fg=DIM)
            self.hint.place(in_=self.table, relx=.5, rely=.5, anchor="center")

    def focus_list(self, event):
        if self.visible:
            first = next(iter(self.visible))
            self.table.focus_set()
            self.table.focus(first)
            self.hover_row(first)
            self.table.see(first)
        return "break"

    def accept(self):
        groups = tuple(item for item in self.items if item.name.casefold() in self.chosen)
        if not groups:
            return
        for group in groups:
            if not group.running():
                self.count.configure(text="Процесс недоступен. Обновите список.", fg=COLORS[State.ERROR])
                return
        self.destroy()
        self.window.begin(ProcessSelection(groups))


class Window:
    def __init__(self, root: tk.Tk, controller: Controller, admin: bool):
        self.root, self.controller = root, controller
        self.admin = admin
        self.events = queue.Queue()
        self.busy = False
        self.pending = set()
        self.stop = threading.Event()
        root.title("VPN Check")
        root.configure(bg=WHITE)
        root.resizable(False, False)
        prepare_window(root)
        setup_buttons(root)
        margin = px(root, 22)
        head = tk.Frame(root, bg=WHITE, pady=px(root, 14))
        head.pack(fill="x", padx=(margin, px(root, 10)))
        self.logo = icon(head, "app", 27)
        if self.logo:
            root.iconphoto(True, self.logo)
            text(head, image=self.logo).pack(side="left", padx=(0, px(root, 7)))
        text(head, "VPN Check", 13, weight=True).pack(side="left")
        window_controls(head, root, minimize=True)
        tk.Frame(head, width=1, height=px(root, 22), bg=RULE).pack(side="right", padx=px(root, 6))
        self.health = Action(head, "  Диагностика", self.diagnose, image=icon(head, "pulse", 17), kind="Compact")
        self.health.pack(side="right")
        rule(root)

        self.list = CheckList(root, margin)
        self.list.pack(fill="both", expand=True)
        self.rows = {}
        for check in controller.all_checks:
            if self.rows:
                rule(self.list.body)
            self.rows[check.key] = CheckRow(self.list.body, check)
        self.admin_btn = None
        if not admin and "dns" in self.rows:
            self.admin_btn = Action(self.rows["dns"].actions, "Дать права", self.enable_capture, kind="Compact")
            self.admin_btn.pack(side="right", pady=(px(root, 6), 0))

        footer = tk.Frame(root, bg=WHITE)
        footer.pack(side="bottom", before=self.list, fill="x")
        rule(footer)
        actions = tk.Frame(footer, bg=WHITE, padx=margin, pady=px(root, 22))
        actions.pack(fill="x")
        hints = tk.Frame(actions, bg=WHITE)
        hints.pack(fill="x")
        self.title = text(hints, size=11, weight=True)
        self.title.grid(row=0, column=0, sticky="w")
        self.prompt = text(hints, size=10, color=DIM, wraplength=px(root, 246))
        self.prompt.grid(row=1, column=0, sticky="w", pady=(px(root, 3), 0))
        hints.columnconfigure(0, weight=1)
        self.reset_btn = Action(hints, "Начать заново", self.reset, kind="Compact")
        self.start = Action(actions, "Измерить без VPN", self.launch, True)
        self.start.pack(fill="x", pady=(px(root, 15), 0))
        self.reset()
        root.update_idletasks()
        height = min(px(root, 406 if admin else 439), int(root.winfo_screenheight() * .84) - px(root, 40))
        root.geometry(f"{px(root, 432)}x{height}")
        root.update_idletasks()
        custom_frame(root)
        root.bind("<Return>", lambda _: self.start.invoke())
        self.timer = root.after(80, self.poll)
        root.bind("<Destroy>", self.shutdown, add=True)

    def shutdown(self, event):
        if event.widget is self.root:
            self.stop.set()
            self.root.after_cancel(self.timer)

    def instruction(self, title, hint, action):
        self.title.configure(text=title)
        self.prompt.configure(text=hint)
        self.start.configure(text=action)

    def fit_content(self):
        self.root.update_idletasks()
        self.list.layout()
        self.root.update_idletasks()

    def reset(self):
        self.controller.reset()
        self.instruction("Отключите VPN", "Сначала запомним ваш обычный IP.", "Измерить без VPN")
        self.reset_btn.grid_remove()
        for check in self.controller.all_checks:
            if not self.admin and check.key in ("dns", "trackers"):
                self.rows[check.key].put("Нужны права", "Нажмите «Дать права» и подтвердите запрос Windows.")
            else:
                self.rows[check.key].put("Ожидание", check.description)
        self.fit_content()
        self.list.canvas.yview_moveto(0)

    def enable_capture(self):
        if not self.busy and elevate():
            self.root.destroy()

    def show_result(self, key, result):
        row = self.rows[key]
        status, note = result.state.value, result.note
        if not self.admin and key in ("dns", "trackers"):
            status = "Нужны права"
        if key == "ipv4":
            baseline = self.controller.before.get(key)
            if result.state == State.READY:
                status = "Адрес получен"
            elif result.state == State.OK:
                status = "IP изменился"
            if result.state != State.READY and baseline and baseline.state == State.READY:
                note += f"\nИсходный IP — {baseline.values[0]}."
        row.put(status, note, COLORS[result.state], result.values)

    def set_busy(self, busy):
        self.busy = busy
        for btn in (self.start, self.reset_btn, self.health, self.admin_btn):
            if btn:
                btn.enable(not busy)

    def background(self, operation, popup=None):
        self.set_busy(True)
        def work():
            try:
                result = operation()
            except Exception as exc:
                result = exc
            self.events.put((popup, result))
        threading.Thread(target=work, daemon=True).start()

    def diagnose(self, popup=None):
        if self.busy:
            return
        if popup is None:
            popup = HealthDialog(self)
        else:
            popup.waiting()
        self.background(self.controller.health, popup)

    def launch(self):
        if self.busy:
            if self.pending == {"trackers"}:
                self.stop.set()
                self.start.configure(text="Останавливаем…")
                self.start.enable(False)
            return
        if self.controller.has_baseline and self.controller.trackers and self.admin:
            ProcessDialog(self)
        else:
            self.begin()

    def begin(self, process=None):
        if self.busy:
            return
        self.stop.clear()
        self.process = process
        checks = self.controller.all_checks if self.controller.has_baseline else self.controller.checks
        self.pending = {check.key for check in checks}
        self.instruction("Идёт замер", "Не переключайте сеть.", "Проверяем…")
        for check in checks:
            last = self.controller.after.get(check.key) or self.controller.before.get(check.key)
            note = str(process) if process and check is self.controller.trackers else check.description
            self.rows[check.key].put("Проверяем…", note, BLUE, last.values if last else ())

        def measure():
            return self.controller.measure(
                process, stop=self.stop,
                on_result=lambda key, result: self.events.put((key, result)),
                progress=lambda left: self.events.put(("trackers", left)))
        self.background(measure)

    def partial(self, key, result):
        if isinstance(result, int):
            self.rows[key].put(f"Осталось {result} с", f"{self.process}\nНаблюдаем за новыми соединениями.", BLUE)
            return
        self.pending.discard(key)
        self.show_result(key, result)
        if self.pending == {"trackers"} and self.process:
            self.instruction("Проверяем трекеры", "Оставьте VPN включённым.", "Остановить наблюдение")
            self.start.enable(True)
        self.fit_content()

    def poll(self):
        while True:
            try:
                target, result = self.events.get_nowait()
            except queue.Empty:
                break
            if isinstance(target, str):
                self.partial(target, result)
                continue
            self.set_busy(False)
            self.pending.clear()
            if isinstance(result, Exception):
                if target and target.winfo_exists():
                    target.destroy()
                self.instruction("Замер не завершён", f"Ошибка — {result}", "Повторить")
            elif target is None:
                self.finish(result)
            elif target.winfo_exists():
                target.finish(result)
        self.timer = self.root.after(80, self.poll)

    def finish(self, results):
        for key, result in results.items():
            self.show_result(key, result)
        self.reset_btn.grid(row=0, column=1, rowspan=2, sticky="e")
        states = {r.state for r in results.values()}
        if not self.controller.has_baseline:
            self.instruction("Отключите VPN", "Проверьте сеть в диагностике.", "Повторить без VPN")
        elif not self.controller.after:
            self.instruction("Подключите VPN", "Включите полный туннель.", "Проверить с VPN")
        elif State.LEAK in states:
            self.instruction("Есть признаки утечки", "Проверьте настройки туннеля.", "Повторить с VPN")
        elif State.CONTACT in states:
            self.instruction("Найден контакт", "Домены указаны в справке «?».", "Повторить с VPN")
        elif states == {State.OK}:
            self.instruction("Проверка завершена", "Признаков утечек не найдено.", "Повторить с VPN")
        else:
            self.instruction("Проверка завершена", "Подробности в «?» у проверки.", "Повторить с VPN")
        self.fit_content()
