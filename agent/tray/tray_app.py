"""System Tray UI always visible to the child (NT1, NT3, NT4, NT5, ADR-10)."""

from __future__ import annotations

import threading
import time
import webbrowser
from typing import Callable

from PIL import Image, ImageDraw
import pystray

from agent.tray.ipc_client import TrayIPCClient, load_child_strings


def create_tray_icon_image() -> Image.Image:
    img = Image.new("RGB", (64, 64), color="#12355b")
    draw = ImageDraw.Draw(img)
    draw.ellipse((10, 10, 54, 54), fill="#38bdf8", outline="#ffffff", width=3)
    draw.text((22, 23), "OG", fill="#12355b")
    return img


def show_what_we_record_window() -> None:
    import tkinter as tk

    strings = load_child_strings()
    root = tk.Tk()
    root.title(strings["what_we_record_title"])
    root.geometry("500x340")
    tk.Label(root, text=strings["what_we_record_title"], font=("Segoe UI", 14, "bold"), fg="#12355b").pack(pady=10)
    for item in strings["what_we_record_items"]:
        tk.Label(root, text=f"• {item}", wraplength=460, justify="left", anchor="w").pack(fill="x", padx=18, pady=4)
    tk.Button(root, text="Đóng", command=root.destroy).pack(pady=14)
    root.mainloop()


def show_child_consent_dialog(on_accept: Callable[[bool, str], None]) -> None:
    """First-run child consent screen per Decree 13/2023 Art. 20 (ADR-10)."""
    import tkinter as tk

    strings = load_child_strings()
    root = tk.Tk()
    root.title(strings["child_consent_title"])
    root.geometry("520x300")
    tk.Label(root, text=strings["child_consent_title"], font=("Segoe UI", 13, "bold"), fg="#12355b").pack(pady=12)
    tk.Label(root, text=strings["child_consent_body"], wraplength=480, justify="left").pack(padx=20, pady=8)

    btns = tk.Frame(root)
    btns.pack(pady=18)
    tk.Button(
        btns,
        text="Em đồng ý",
        bg="#15803d",
        fg="#ffffff",
        padx=14,
        pady=6,
        command=lambda: (on_accept(True, strings["text_version"]), root.destroy()),
    ).pack(side="left", padx=8)
    tk.Button(
        btns,
        text="Em cần hỏi thêm ba mẹ",
        padx=14,
        pady=6,
        command=lambda: (on_accept(False, strings["text_version"]), root.destroy()),
    ).pack(side="left", padx=8)
    root.mainloop()


class OpenGuardTrayApp:
    """Tray controller managing visible icon, startup notice, 20-20-20 reminder, and child actions."""

    def __init__(self, ipc_port: int = 0, dashboard_url: str = "http://127.0.0.1:8443") -> None:
        self.strings = load_child_strings()
        self.ipc = TrayIPCClient(port=ipc_port)
        self.dashboard_url = dashboard_url.rstrip("/")
        self.icon: pystray.Icon | None = None
        self._stop = threading.Event()

    def _request_more_time(self) -> None:
        self.ipc.send(
            {"kind": "request.create", "req_kind": "MORE_TIME", "message": "Em xin thêm 15 phút để học bài."}
        )

    def _open_transparency(self) -> None:
        threading.Thread(target=show_what_we_record_window, daemon=True).start()

    def _open_child_reports(self) -> None:
        webbrowser.open(f"{self.dashboard_url}/child")

    def _idle_and_eye_loop(self) -> None:
        elapsed = 0
        while not self._stop.is_set():
            self.ipc.send_idle_report()
            time.sleep(15)
            elapsed += 15
            if elapsed >= 1200 and self.icon:  # 20-20-20 rule (CÓ THÌ TỐT)
                elapsed = 0
                try:
                    self.icon.notify(self.strings["eye_break_202020"], "Nghỉ mắt 20-20-20")
                except Exception:
                    pass

    def run(self) -> None:
        self.ipc.connect()
        menu = pystray.Menu(
            pystray.MenuItem("Ứng dụng này ghi nhận gì về em?", lambda: self._open_transparency()),
            pystray.MenuItem("Hôm nay em đã dùng gì? (Báo cáo)", lambda: self._open_child_reports()),
            pystray.MenuItem("Xin thêm giờ", lambda: self._request_more_time()),
        )
        self.icon = pystray.Icon("OpenGuardKids", create_tray_icon_image(), "OpenGuard Kids", menu)

        def _on_setup(icon: pystray.Icon) -> None:
            icon.visible = True
            try:
                icon.notify(self.strings["startup_body"], self.strings["startup_title"])
            except Exception:
                pass
            threading.Thread(target=self._idle_and_eye_loop, daemon=True).start()

        self.icon.run(setup=_on_setup)


if __name__ == "__main__":
    OpenGuardTrayApp().run()
