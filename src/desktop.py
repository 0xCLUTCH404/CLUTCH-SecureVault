"""SecureVault desktop preview. No secret is passed in command arguments."""
import os
import queue
import subprocess
import sys
import threading
import tkinter as tk

CLUTCH_BRAND_DATA = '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'
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

PROJECT = "CLUTCH-SecureVault"
BG, PANEL, RED, WHITE = "#09090b", "#18181b", "#ee0113", "#ffffff"


def backend_path():
    root = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parents[1]))
    name = "clutch-securevault.exe" if os.name == "nt" else "clutch-securevault"
    return root / name if getattr(sys, "frozen", False) else root / "target" / "release" / name


def execute(action, source, destination, password, confirmation=""):
    if action not in ("encrypt", "decrypt", "verify"):
        raise ValueError("Invalid operation")
    if not password or "\n" in password or "\r" in password or len(password.encode("utf-8")) > 4096:
        raise ValueError("Enter a nonempty single-line passphrase of at most 4096 UTF-8 bytes.")
    if action == "encrypt" and password != confirmation:
        raise ValueError("Passphrases do not match.")
    binary = backend_path()
    if not binary.is_file():
        raise FileNotFoundError("Build the Rust backend using cargo build --release --locked first.")
    if not source or (action != "verify" and not destination):
        raise ValueError("Select source and destination.")
    source = Path(source).absolute()
    if not source.is_file():
        raise ValueError("Select an existing source file.")
    command = [str(binary), "--passphrase-stdin", action, str(source)]
    if action != "verify":
        destination = Path(destination).absolute()
        if destination.exists() or not destination.parent.is_dir():
            raise ValueError("Select a new destination in an existing directory.")
        command.append(str(destination))
    payload = bytearray(password.encode("utf-8") + b"\n")
    if action == "encrypt":
        payload.extend(confirmation.encode("utf-8") + b"\n")
    try:
        # Fixed, absolute trusted binary; no shell and no passphrase in argv or environment.
        result = subprocess.run(
            command,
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
        self.brand_image = tk.PhotoImage(data=CLUTCH_BRAND_DATA)
        root.iconphoto(True, self.brand_image)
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
        banner = tk.Frame(body, bg=BG)
        banner.pack(fill="x")
        tk.Label(banner, image=self.brand_image, bg=BG).pack(side="left", padx=(0, 10))
        tk.Label(banner, text="CLUTCH // SECUREVAULT", font=("Segoe UI", 24, "bold"), fg=RED, bg=BG).pack(side="left")
        tk.Frame(body, bg=RED, height=3).pack(fill="x", pady=12)
        ttk.Label(body, text="Authenticated encryption / decryption", font=("Segoe UI", 16, "bold")).pack(anchor="w")
        ttk.Label(body, text="Experimental — use disposable test files only; independent review pending.").pack(anchor="w", pady=8)
        form = ttk.Frame(body)
        form.pack(fill="x")
        form.columnconfigure(1, weight=1)
        self.action = tk.StringVar(value="encrypt")
        self.source, self.destination, self.password, self.confirm = (tk.StringVar() for _ in range(4))
        ttk.Label(form, text="Operation").grid(row=0, column=0, sticky="w")
        ttk.Combobox(form, values=["encrypt", "decrypt", "verify"], textvariable=self.action, state="readonly").grid(row=0, column=1, sticky="ew", pady=5)
        for i, (label, var, mode) in enumerate([
            ("Source file", self.source, "source"), ("New destination (not used for verify)", self.destination, "destination"),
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
            code, error = execute(*args)
            self.events.put((code, error, args[0]))
        except (ValueError, OSError) as exc:
            self.events.put((1, str(exc), args[0]))

    def poll(self):
        try:
            code, error, action = self.events.get_nowait()
        except queue.Empty:
            pass
        else:
            self.busy = False
            self.button.configure(state="normal")
            if code == 0:
                self.status.set("Vault authenticated. No output written." if action == "verify" else "Completed. Source retained.")
            else:
                self.status.set("Operation failed: " + error)
        self.root.after(100, self.poll)

    def close(self):
        if self.busy:
            messagebox.showinfo(PROJECT, "Wait until the current operation finishes.")
        else:
            self.root.destroy()


if __name__ == "__main__":
    from studio_core import operations
    from studio_ui import Studio
    root = tk.Tk()
    if "--classic" in sys.argv:
        App(root)
    else:
        Studio(root, PROJECT, CLUTCH_BRAND_DATA, operations(execute), App)
    root.mainloop()
