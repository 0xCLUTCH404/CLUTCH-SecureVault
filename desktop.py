"""SecureVault desktop preview. No secret is passed in command arguments."""
import os
import queue
import subprocess
import sys
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

PROJECT = "CLUTCH-SecureVault"
BG, PANEL, RED, WHITE = "#09090b", "#18181b", "#ee0113", "#ffffff"


def backend_path():
    root = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
    name = "clutch-securevault.exe" if os.name == "nt" else "clutch-securevault"
    return root / name if getattr(sys, "frozen", False) else root / "target" / "release" / name


def execute(action, source, destination, password, confirmation=""):
    if action not in ("encrypt", "decrypt"):
        raise ValueError("Invalid operation")
    if not password or "\n" in password or "\r" in password or len(password.encode("utf-8")) > 4096:
        raise ValueError("Enter a nonempty single-line passphrase of at most 4096 UTF-8 bytes.")
    if action == "encrypt" and password != confirmation:
        raise ValueError("Passphrases do not match.")
    binary = backend_path()
    if not binary.is_file():
        raise FileNotFoundError("Build the Rust backend using cargo build --release --locked first.")
    if not source or not destination:
        raise ValueError("Select source and destination.")
    source = Path(source).absolute()
    destination = Path(destination).absolute()
    if not source.is_file() or destination.exists() or not destination.parent.is_dir():
        raise ValueError("Select an existing file and a new destination in an existing directory.")
    payload = bytearray(password.encode("utf-8") + b"\n")
    if action == "encrypt":
        payload.extend(confirmation.encode("utf-8") + b"\n")
    try:
        # Fixed, absolute trusted binary; no shell and no passphrase in argv or environment.
        result = subprocess.run(
            [str(binary), "--passphrase-stdin", action, str(source), str(destination)],
            input=payload, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
        return result.returncode, result.stderr.decode("utf-8", errors="replace")
    finally:
        payload[:] = b"\0" * len(payload)


class App:
    def __init__(self, root):
        self.root, self.events = root, queue.Queue()
        self.busy = False
        root.title(PROJECT)
        root.geometry("920x600")
        root.minsize(720, 550)
        root.configure(bg=BG)
        root.protocol("WM_DELETE_WINDOW", self.close)
        style = ttk.Style(root)
        style.theme_use("clam")
        style.configure("TFrame", background=BG)
        style.configure("TLabel", background=BG, foreground=WHITE, font=("Segoe UI", 10))
        style.configure("TButton", background=PANEL, foreground=WHITE, padding=8)
        style.configure("Run.TButton", background=RED, foreground=WHITE, padding=12)
        style.configure("TEntry", fieldbackground=PANEL, foreground=WHITE, insertcolor=WHITE, padding=6)
        body = ttk.Frame(root, padding=24)
        body.pack(fill="both", expand=True)
        tk.Label(body, text="CLUTCH // SECUREVAULT", font=("Segoe UI", 24, "bold"), fg=RED, bg=BG).pack(anchor="w")
        tk.Frame(body, bg=RED, height=3).pack(fill="x", pady=12)
        ttk.Label(body, text="Authenticated encryption / decryption", font=("Segoe UI", 16, "bold")).pack(anchor="w")
        ttk.Label(body, text="Experimental — use disposable test files only; independent review pending.").pack(anchor="w", pady=8)
        form = ttk.Frame(body)
        form.pack(fill="x")
        form.columnconfigure(1, weight=1)
        self.action = tk.StringVar(value="encrypt")
        self.source, self.destination, self.password, self.confirm = (tk.StringVar() for _ in range(4))
        ttk.Label(form, text="Operation").grid(row=0, column=0, sticky="w")
        ttk.Combobox(form, values=["encrypt", "decrypt"], textvariable=self.action, state="readonly").grid(row=0, column=1, sticky="ew", pady=5)
        for i, (label, var, mode) in enumerate([
            ("Source file", self.source, "source"), ("New destination", self.destination, "destination"),
            ("Passphrase", self.password, "secret"), ("Confirm (encryption only)", self.confirm, "secret")
        ], start=1):
            ttk.Label(form, text=label).grid(row=i, column=0, sticky="w", padx=(0, 12))
            ttk.Entry(form, textvariable=var, show="*" if mode == "secret" else "").grid(row=i, column=1, sticky="ew", pady=5)
            if mode != "secret":
                ttk.Button(form, text="Browse", command=lambda v=var, m=mode: self.browse(v, m)).grid(row=i, column=2, padx=8)
        self.button = ttk.Button(body, text="RUN OPERATION", style="Run.TButton", command=self.start)
        self.button.pack(anchor="w", pady=15)
        self.status = tk.StringVar(value="Ready")
        ttk.Label(body, textvariable=self.status, wraplength=680).pack(anchor="w")
        root.after(100, self.poll)

    def browse(self, var, mode):
        value = filedialog.askopenfilename() if mode == "source" else filedialog.asksaveasfilename()
        if value:
            var.set(value)

    def start(self):
        if self.busy:
            return
        args = (self.action.get(), self.source.get(), self.destination.get(), self.password.get(), self.confirm.get())
        self.password.set("")
        self.confirm.set("")
        self.busy = True
        self.button.configure(state="disabled")
        self.status.set("Working...")
        threading.Thread(target=self.worker, args=args, daemon=True).start()

    def worker(self, *args):
        try:
            self.events.put(execute(*args))
        except (ValueError, OSError) as exc:
            self.events.put((1, str(exc)))

    def poll(self):
        try:
            code, error = self.events.get_nowait()
        except queue.Empty:
            pass
        else:
            self.busy = False
            self.button.configure(state="normal")
            self.status.set("Completed. Source retained." if code == 0 else "Operation failed: " + error)
        self.root.after(100, self.poll)

    def close(self):
        if self.busy:
            messagebox.showinfo(PROJECT, "Wait until the current operation finishes.")
        else:
            self.root.destroy()


if __name__ == "__main__":
    root = tk.Tk()
    App(root)
    root.mainloop()
