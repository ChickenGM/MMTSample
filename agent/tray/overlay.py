"""Lock Overlay (multi-monitor, NT6 + 111/113/114/115) & Block Reason Dialog (NT4)."""

from __future__ import annotations

import webbrowser
from typing import Callable

from agent.tray.ipc_client import load_child_strings


def show_lock_overlay(
    reason: str,
    actor: str,
    nt6_domains: list[str] | None = None,
    on_request_more_time: Callable[[], None] | None = None,
) -> None:
    """Display fullscreen Tkinter lock overlay with NT6 school links and emergency numbers."""
    import tkinter as tk

    strings = load_child_strings()
    root = tk.Tk()
    root.title("OpenGuard Kids - Giờ nghỉ ngơi")
    root.attributes("-fullscreen", True)
    root.attributes("-topmost", True)
    root.configure(bg="#12355b")
    root.protocol("WM_DELETE_WINDOW", lambda: None)  # Prevent Alt+F4 closing lock overlay

    frame = tk.Frame(root, bg="#12355b", padx=40, pady=40)
    frame.pack(expand=True)

    tk.Label(
        frame, text=strings["locked_title"], font=("Segoe UI", 26, "bold"), fg="#ffffff", bg="#12355b"
    ).pack(pady=10)
    tk.Label(
        frame,
        text=f"Lý do: {reason} (Đặt bởi: {actor})",
        font=("Segoe UI", 14),
        fg="#dbeafe",
        bg="#12355b",
    ).pack(pady=6)
    tk.Label(
        frame,
        text=strings["locked_subtitle"],
        font=("Segoe UI", 12),
        fg="#e2e8f0",
        bg="#12355b",
        wraplength=700,
    ).pack(pady=10)

    if on_request_more_time:
        tk.Button(
            frame,
            text="Xin thêm giờ",
            font=("Segoe UI", 13, "bold"),
            bg="#f59e0b",
            fg="#111827",
            padx=20,
            pady=8,
            command=on_request_more_time,
        ).pack(pady=12)

    nt6_frame = tk.LabelFrame(
        frame, text="Cổng học tập & Trợ giúp (Miễn chặn vĩnh viễn - NT6)", fg="#ffffff", bg="#1e40af", padx=12, pady=10
    )
    nt6_frame.pack(pady=10, fill="x")
    for dom in (nt6_domains or ["tongdai111.vn", "moet.gov.vn", "hcmus.edu.vn"]):
        tk.Button(
            nt6_frame,
            text=f"Mở {dom}",
            command=lambda d=dom: webbrowser.open(f"https://{d}"),
            bg="#ffffff",
            fg="#12355b",
        ).pack(side="left", padx=6, pady=4)

    em_text = "  |  ".join(f"{e['label']}: {e['number']}" for e in strings["emergency_lines"])
    tk.Label(frame, text=em_text, font=("Segoe UI", 11, "bold"), fg="#fde68a", bg="#12355b").pack(pady=14)
    root.mainloop()


def show_block_explanation_dialog(
    subject: str,
    reason: str,
    actor: str,
    on_wrong_block: Callable[[str], None] | None = None,
) -> None:
    """Show transparent explanation dialog when an app or domain is blocked (NT4, NT3)."""
    import tkinter as tk

    strings = load_child_strings()
    root = tk.Tk()
    root.title("OpenGuard Kids - Thông báo")
    root.geometry("460x260")
    root.attributes("-topmost", True)

    tk.Label(root, text=strings["blocked_title"], font=("Segoe UI", 13, "bold"), fg="#991b1b").pack(pady=10)
    tk.Label(root, text=f"Đối tượng: {subject}", font=("Segoe UI", 11, "bold")).pack(pady=4)
    tk.Label(
        root,
        text=strings["blocked_explain_template"].format(reason=reason, actor=actor),
        wraplength=420,
        font=("Segoe UI", 10),
    ).pack(pady=8)

    btn_row = tk.Frame(root)
    btn_row.pack(pady=14)
    if on_wrong_block:
        tk.Button(
            btn_row,
            text="Em nghĩ trang này bị chặn nhầm",
            bg="#2563eb",
            fg="#ffffff",
            command=lambda: (on_wrong_block(subject), root.destroy()),
        ).pack(side="left", padx=6)
    tk.Button(btn_row, text="Đã hiểu", command=root.destroy).pack(side="left", padx=6)
    root.mainloop()
