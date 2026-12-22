"""c0mr4de desktop launcher (built into c0mr4de.exe with PyInstaller).

Double-click flow:
  1. If the c0mr4de server is not already answering on :8800, start it in the
     background (no console window) from the installed repo.
  2. Show a small "starting" splash until the server answers.
  3. Open the UI in its own app window (Edge/Chrome --app, own profile, so it
     looks and behaves like a desktop app, not a browser tab).
  4. When that window is closed, stop the server if this launcher started it.

The exe is a launcher for THIS machine's install: REPO and PYTHON are baked in
at build time (see build_exe.ps1), so it always runs your current code.
"""
from __future__ import annotations

import os
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path

# replaced at build time by build_exe.ps1; the defaults work when run as a script
REPO = Path(os.environ.get("C0MR4DE_REPO", r"__REPO__"))
PYTHON = os.environ.get("C0MR4DE_PYTHON", r"__PYTHON__")
PORT = 8800
URL = f"http://127.0.0.1:{PORT}/"
NO_WINDOW = 0x08000000   # CREATE_NO_WINDOW

if "__REPO__" in str(REPO):
    REPO = Path(__file__).resolve().parents[1]
if "__PYTHON__" in PYTHON:
    PYTHON = sys.executable


def log(msg: str) -> None:
    try:
        (REPO / "workspace").mkdir(exist_ok=True)
        with open(REPO / "workspace" / "launcher.log", "a", encoding="utf-8") as f:
            f.write(time.strftime("%Y-%m-%d %H:%M:%S ") + msg + "\n")
    except OSError:
        pass


def server_up() -> bool:
    try:
        with urllib.request.urlopen(URL, timeout=1.5) as r:
            return r.status == 200
    except Exception:
        return False


def start_server() -> subprocess.Popen:
    pyw = Path(PYTHON).with_name("pythonw.exe")
    exe = str(pyw if pyw.exists() else PYTHON)
    out = open(REPO / "workspace" / "server.log", "a", encoding="utf-8")
    log(f"starting server: {exe} -m c0mr4de.web.app (cwd {REPO})")
    return subprocess.Popen([exe, "-m", "c0mr4de.web.app"], cwd=str(REPO), stdout=out, stderr=out,
                            creationflags=NO_WINDOW)


def browser() -> str | None:
    pf, pf86, la = os.environ.get("ProgramFiles", ""), os.environ.get("ProgramFiles(x86)", ""), os.environ.get("LOCALAPPDATA", "")
    for p in (rf"{pf86}\Microsoft\Edge\Application\msedge.exe", rf"{pf}\Microsoft\Edge\Application\msedge.exe",
              rf"{pf}\Google\Chrome\Application\chrome.exe", rf"{pf86}\Google\Chrome\Application\chrome.exe",
              rf"{la}\Google\Chrome\Application\chrome.exe"):
        if p and Path(p).exists():
            return p
    return None


def open_window() -> subprocess.Popen | None:
    b = browser()
    if not b:
        import webbrowser
        webbrowser.open(URL)
        return None
    profile = REPO / "workspace" / "app-window"   # own profile => separate process we can wait on
    return subprocess.Popen([b, f"--app={URL}", f"--user-data-dir={profile}", "--window-size=1280,860",
                             "--no-first-run", "--no-default-browser-check"])


def splash_until_ready(proc: subprocess.Popen | None, timeout: float = 180) -> bool:
    """Small warm splash while the server boots. Returns True once it answers."""
    import tkinter as tk
    ok = {"v": False}
    root = tk.Tk()
    root.overrideredirect(True)
    w, h = 400, 150
    root.geometry(f"{w}x{h}+{(root.winfo_screenwidth() - w) // 2}+{(root.winfo_screenheight() - h) // 2}")
    root.configure(bg="#16130f")
    logo = ("▄▀▀ █▀█ █▀▄▀█ █▀█ █ █ █▀▄ █▀▀\n"
            "▀▄▄ █▄█ █ ▀ █ █▀▄ ▀▀█ █▄▀ ██▄")
    tk.Label(root, text=logo, fg="#f0a35e", bg="#16130f", font=("Consolas", 14), justify="left").pack(pady=(22, 6))
    msg = tk.Label(root, text="starting the engine...", fg="#b8ad9c", bg="#16130f", font=("Segoe UI", 10))
    msg.pack()
    bar = tk.Canvas(root, width=280, height=4, bg="#2a241d", highlightthickness=0)
    bar.pack(pady=14)
    dot = bar.create_rectangle(0, 0, 60, 4, fill="#f0a35e", width=0)
    t0 = time.time()

    def tick():
        x = int((time.time() - t0) * 160) % 340 - 60
        bar.coords(dot, x, 0, x + 60, 4)
        if ok["v"]:
            root.destroy()
            return
        if proc is not None and proc.poll() is not None:
            msg.config(text="the engine stopped - see workspace\\server.log", fg="#e58b7f")
            root.after(4000, root.destroy)
            return
        if time.time() - t0 > timeout:
            msg.config(text="still not up after 3 min - see workspace\\server.log", fg="#e58b7f")
            root.after(4000, root.destroy)
            return
        root.after(30, tick)

    def poll():
        while not ok["v"] and time.time() - t0 < timeout and (proc is None or proc.poll() is None):
            if server_up():
                ok["v"] = True
                return
            time.sleep(0.4)

    threading.Thread(target=poll, daemon=True).start()
    tick()
    root.mainloop()
    return ok["v"]


def main() -> int:
    log("launcher start")
    started = None
    if not server_up():
        started = start_server()
        if not splash_until_ready(started):
            log("server did not come up")
            if started.poll() is None:
                started.terminate()
            return 1
    win = open_window()
    if win is not None:
        t0 = time.time()
        win.wait()                 # returns when the app window is closed
        log("window closed")
        if time.time() - t0 < 5:
            # the browser handed the window to an already-running instance, so this
            # process exiting does not mean the operator closed it: keep the engine up
            log("window handed off to an existing browser process; engine left running")
            return 0
        if started is not None and started.poll() is None:
            started.terminate()
            log("server stopped")
    return 0


if __name__ == "__main__":
    sys.exit(main())
