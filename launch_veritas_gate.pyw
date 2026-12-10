"""VERITAS-GATE control panel (double-click, or pythonw). A thin Tkinter window over VeritasLauncherController.

`launch_veritas_gate.pyw --proxy` keeps the old behaviour: run the proxy in this process without a window and open the cockpit.
"""
import sys
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from veritas_gate.installer.windows_installer import MODES, REDACTION_MODES
from veritas_gate.launcher import LauncherError, VeritasLauncherController
from veritas_gate.launcher import main
from veritas_gate.policy.profiles import PROFILE_NAMES

BADGE = {"RUNNING": "#1b7f3b", "STOPPED": "#5b6470", "ERROR": "#b3261e"}


def build_window(root: tk.Tk, controller: VeritasLauncherController) -> None:
    cfg = controller.load_config()
    root.title("VERITAS-GATE")
    root.resizable(False, False)
    frame = ttk.Frame(root, padding=14)
    frame.grid()
    badge = tk.Label(frame, text="STOPPED", width=12, fg="white", bg=BADGE["STOPPED"], font=("Segoe UI", 11, "bold"))
    badge.grid(row=0, column=0, columnspan=2, sticky="ew", pady=(0, 10))
    note = ttk.Label(frame, text="", wraplength=300)
    note.grid(row=1, column=0, columnspan=2, sticky="w")
    mode, profile, redaction = tk.StringVar(value=cfg["mode"]), tk.StringVar(value=cfg["profile"]), tk.StringVar(value=cfg["redaction_mode"])
    for row, (label, var, values) in enumerate((("Mode", mode, MODES), ("Profile", profile, PROFILE_NAMES), ("Redaction", redaction, REDACTION_MODES)), start=2):
        ttk.Label(frame, text=label).grid(row=row, column=0, sticky="w", pady=2)
        ttk.Combobox(frame, textvariable=var, values=list(values), state="readonly", width=18).grid(row=row, column=1, sticky="e", pady=2)

    def paint() -> None:
        state = controller.status()
        badge.config(text=state, bg=BADGE[state])
        if controller.last_error:
            note.config(text=controller.last_error)

    def tick() -> None:
        paint()
        root.after(1000, tick)

    def guarded(action):
        def run_action() -> None:
            try:
                action()
            except LauncherError as exc:
                note.config(text=str(exc))
                messagebox.showwarning("VERITAS-GATE", str(exc))
            paint()
        return run_action

    def start() -> None:
        controller.save_config(mode.get(), profile.get(), redaction.get())
        controller.start()
        note.config(text="Listening on 127.0.0.1 only.")

    def stop() -> None:
        controller.stop()
        note.config(text="Stopped.")

    def report() -> None:
        folder = filedialog.askdirectory(title="Where should the report be saved?")
        if folder:
            note.config(text=f"Report saved: {controller.generate_report(Path(folder))}")

    buttons = (("Start", start), ("Stop", stop), ("Open Cockpit", controller.open_cockpit), ("Generate 7-day A4 Report", report))
    for row, (text, action) in enumerate(buttons, start=5):
        ttk.Button(frame, text=text, command=guarded(action)).grid(row=row, column=0, columnspan=2, sticky="ew", pady=3)

    def close() -> None:
        controller.stop()
        root.destroy()

    root.protocol("WM_DELETE_WINDOW", close)
    tick()


def run() -> int:
    root = tk.Tk()
    build_window(root, VeritasLauncherController())
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main() if "--proxy" in sys.argv else run())
