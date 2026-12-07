#!/usr/bin/env python3
"""App cửa sổ đơn: mở .docx → file đó được gài canary (bảo vệ)."""
from __future__ import annotations

import os
import shutil
import socket
import subprocess
import sys
import threading
import time
from datetime import datetime
from pathlib import Path
import tkinter as tk
from tkinter import filedialog, messagebox

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

from docx_canary import (  # noqa: E402
    _read_doc_xml,
    cmd_wrap,
    decode_from_bytes,
)
import fim_detect  # noqa: E402
import front_cam  # noqa: E402

BG = "#F3F5F7"
CARD = "#FFFFFF"
INK = "#1A1D21"
MUTED = "#667085"
LINE = "#E4E7EC"
GREEN = "#067647"
GREEN_BG = "#E8F7EF"
RED = "#B42318"
RED_BG = "#FEE4E2"
BLUE = "#175CD3"
BLUE_BG = "#D1E9FF"
AMBER = "#B54708"
AMBER_BG = "#FEF0C7"
ACCENT = "#0B6E4F"


def sha256_file(path: Path) -> str:
    return fim_detect.sha256_file(path)


def local_ip() -> str:
    for cmd in (
        ["ipconfig", "getifaddr", "en0"],
        ["ipconfig", "getifaddr", "en1"],
    ):
        try:
            out = subprocess.check_output(cmd, text=True, timeout=2).strip()
            if out:
                return out
        except (subprocess.CalledProcessError, FileNotFoundError, subprocess.TimeoutExpired):
            pass
    try:
        return socket.gethostbyname(socket.gethostname())
    except OSError:
        return "0.0.0.0"


def current_user() -> str:
    return os.environ.get("USER") or os.environ.get("LOGNAME") or "user"


def read_imessage_to() -> str:
    env = os.environ.get("DFIR_IMESSAGE_TO", "").strip()
    if env:
        return env
    cfg = ROOT / "imessage.local"
    if not cfg.is_file():
        return ""
    for line in cfg.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line.startswith("TO="):
            return line.split("=", 1)[1].strip().strip("\"'")
    return ""


def osa_escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace('"', '\\"')


def _osa_send_text(dest: str, body: str) -> bool:
    script = (
        f'tell application "Messages" to send "{osa_escape(body)}" to buddy "{osa_escape(dest)}"'
    )
    try:
        subprocess.run(
            ["osascript", "-e", script],
            check=True,
            timeout=15,
            capture_output=True,
            text=True,
        )
        return True
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, FileNotFoundError):
        return False


def _osa_send_file(dest: str, path: Path) -> bool:
    posix = str(path.resolve())
    script = (
        f'set media to POSIX file "{osa_escape(posix)}"\n'
        f'tell application "Messages" to send media to buddy "{osa_escape(dest)}"'
    )
    try:
        subprocess.run(
            ["osascript", "-e", script],
            check=True,
            timeout=20,
            capture_output=True,
            text=True,
        )
        return True
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, FileNotFoundError):
        return False


def wifi_ssid() -> str:
    try:
        out = subprocess.check_output(
            ["networksetup", "-getairportnetwork", "en0"],
            text=True,
            timeout=3,
        ).strip()
        if "Current Wi-Fi Network:" in out:
            return out.split(":", 1)[1].strip()
    except (subprocess.CalledProcessError, FileNotFoundError, subprocess.TimeoutExpired):
        pass
    return ""


def public_geo() -> str:
    import json
    import urllib.request

    try:
        with urllib.request.urlopen("https://ipinfo.io/json", timeout=4) as resp:
            data = json.loads(resp.read().decode("utf-8", "replace"))
    except Exception:
        return ""
    city = data.get("city") or ""
    region = data.get("region") or ""
    country = data.get("country") or ""
    loc = data.get("loc") or ""
    ip = data.get("ip") or ""
    place = ", ".join(p for p in (city, region, country) if p)
    lines = []
    if ip:
        lines.append(f"IP công cộng: {ip}")
    if place:
        lines.append(f"Khu vực: {place}")
    if loc:
        lines.append(f"Tọa độ: {loc}")
        lines.append(f"Bản đồ: https://maps.apple.com/?ll={loc}&q=MacBook")
    return "\n".join(lines)


def mac_location_text() -> str:
    host = socket.gethostname()
    user = current_user()
    lan = local_ip()
    ssid = wifi_ssid()
    lines = [
        f"Máy: {host}",
        f"User: {user}",
        f"LAN: {lan}",
    ]
    if ssid:
        lines.append(f"Wi-Fi: {ssid}")
    geo = public_geo()
    if geo:
        lines.append(geo)
    return "\n".join(lines)


def capture_front_camera(dest: Path | None = None) -> Path | None:
    """Chụp 1 ảnh camera trước. Cần quyền Camera cho Python / app."""
    return front_cam.capture(dest)


def send_imessage(body: str, shot: Path | None = None) -> bool:
    dest = read_imessage_to()
    if not dest or dest in {"+84xxxxxxxxx", "YOUR_NUMBER", "changeme"}:
        return False
    if dest.upper() == "SELF":
        dest = os.environ.get("APPLE_ID", "") or dest
    loc = mac_location_text()
    full = f"{body}\n\nVi tri MacBook\n{loc}"
    ok = _osa_send_text(dest, full)
    if shot is None:
        shot = capture_front_camera()
    if shot:
        ok = _osa_send_file(dest, shot) or ok
    return ok


def send_imessage_async(body: str, shot: Path | None = None) -> None:
    threading.Thread(target=send_imessage, args=(body, shot), daemon=True).start()


def canary_of(path: Path) -> str:
    try:
        return decode_from_bytes(_read_doc_xml(path))
    except Exception:
        return ""


def is_protected(path: Path) -> bool:
    return fim_detect.is_protected(path)


def file_write_unlock(path: Path) -> None:
    """Bỏ khóa ghi + quarantine để Word Cmd+S được."""
    if sys.platform == "darwin":
        subprocess.run(["chflags", "nouchg,noschg", str(path)], capture_output=True, check=False)
        for attr in (
            "com.apple.quarantine",
            "com.apple.FinderInfo",
        ):
            subprocess.run(
                ["xattr", "-d", attr, str(path)],
                capture_output=True,
                check=False,
            )
    try:
        os.chmod(path, 0o644)
    except OSError:
        pass


def file_write_lock(path: Path) -> None:
    """Khóa ghi: chmod 444 + Finder Locked (uchg). Word không lưu đè được."""
    try:
        os.chmod(path, 0o444)
    except OSError:
        pass
    if sys.platform == "darwin":
        subprocess.run(["chflags", "uchg", str(path)], capture_output=True, check=False)


def is_write_locked(path: Path) -> bool:
    try:
        if not os.access(path, os.W_OK):
            return True
    except OSError:
        return False
    if sys.platform == "darwin":
        try:
            out = subprocess.check_output(["ls", "-lO", str(path)], text=True)
            return "uchg" in out
        except (subprocess.CalledProcessError, FileNotFoundError):
            pass
        return False


OPEN_FLAG = Path("/tmp/baovedocx.open")
HEARTBEAT = Path("/tmp/baovedocx.heartbeat")


def word_app() -> str | None:
    for name in ("Microsoft Word", "Pages"):
        if Path(f"/Applications/{name}.app").is_dir():
            return name
    return None


def default_docx() -> Path | None:
    p = ROOT / "tailieumat.docx"
    if p.is_file():
        return p
    inbox = ROOT / "inbox"
    if inbox.is_dir():
        docs = sorted(
            (x for x in inbox.glob("*.docx") if x.is_file()),
            key=lambda x: x.stat().st_mtime,
            reverse=True,
        )
        if docs:
            return docs[0]
    return None


def file_stat(path: Path) -> tuple[int, int]:
    st = path.stat()
    return int(st.st_mtime_ns), int(st.st_size)


def mac_notify(title: str, body: str) -> None:
    subprocess.Popen(
        [
            "osascript",
            "-e",
            f'display notification "{osa_escape(body[:140])}" with title "{osa_escape(title)}" sound name "Sosumi"',
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    snd = Path("/System/Library/Sounds/Sosumi.aiff")
    if snd.is_file():
        subprocess.Popen(
            ["afplay", str(snd)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )


def word_is_running() -> bool:
    try:
        out = subprocess.check_output(
            [
                "osascript",
                "-e",
                'tell application "System Events" to (name of processes) contains "Microsoft Word"',
            ],
            text=True,
            timeout=3,
        ).strip()
        return out.lower() == "true"
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, FileNotFoundError):
        return False


def word_doc_dirty(filename: str) -> bool | None:
    """True nếu Word đang mở file này và chưa lưu. None nếu không hỏi được."""
    if not word_is_running():
        return None
    script = (
        'tell application "Microsoft Word"\n'
        '  if (count of documents) = 0 then return "NO_DOCS"\n'
        '  set acc to ""\n'
        "  repeat with d in documents\n"
        '    set acc to acc & (name of d as string) & tab & (saved of d as string) & linefeed\n'
        "  end repeat\n"
        "  return acc\n"
        "end tell"
    )
    try:
        out = subprocess.check_output(
            ["osascript", "-e", script],
            text=True,
            timeout=4,
        )
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, FileNotFoundError):
        return None
    want = filename.lower()
    stem = Path(filename).stem.lower()
    for line in out.splitlines():
        if "\t" not in line:
            continue
        name, saved = line.split("\t", 1)
        n = name.strip().lower()
        if want not in n and stem not in n:
            continue
        return saved.strip().lower() in {"false", "no", "0"}
    return False


class ProtectApp:
    def __init__(self, start_file: Path | None = None) -> None:
        self.path: Path | None = None
        self.baseline = ""
        self.baseline_mtime = 0
        self.baseline_size = 0
        self.baseline_inode = 0
        self.watching = False
        self.alerted = False
        self.notify_once = False
        self.exfil_alerted: set[str] = set()
        self.skip_paths: set[str] = set()
        self.watch_started_at = 0.0
        self.armed_at = 0.0
        self.word_dirty_since = 0.0
        self.word_dirty_flag = False
        self.word_holds_file = False
        self.owner_unlocked = False
        self.origin_tag = ""
        self._next_copy_scan = 0.0
        threading.Thread(target=self._word_poll_loop, args=(), daemon=True).start()

        self.root = tk.Tk()
        self.root.title("Bảo vệ tài liệu")
        self.root.configure(bg=BG)
        self.root.minsize(460, 780)
        self.root.geometry("500x820")

        self._build()
        chosen = start_file or default_docx()
        self.root.after(200, lambda p=chosen: self.load_file(p) if p else None)
        self.root.after(400, self._poll_handoff)

    def _build(self) -> None:
        pad = {"padx": 28, "pady": 0}
        tk.Label(
            self.root,
            text="Bảo vệ tài liệu",
            font=("Helvetica Neue", 26, "bold"),
            fg=INK,
            bg=BG,
        ).pack(anchor="w", padx=28, pady=(28, 4))
        tk.Label(
            self.root,
            text="Gõ trong Word là báo động (không cần đợi Cmd+S).\nChủ sửa hợp lệ: Cho phép sửa → Khóa lại.",
            font=("Helvetica Neue", 13),
            fg=MUTED,
            bg=BG,
            justify="left",
        ).pack(anchor="w", **pad)

        self.drop = tk.Frame(self.root, bg=CARD, highlightbackground=LINE, highlightthickness=1)
        self.drop.pack(fill="x", padx=28, pady=(22, 0), ipady=8)

        self.file_name = tk.Label(
            self.drop,
            text="Chưa chọn file",
            font=("Helvetica Neue", 16, "bold"),
            fg=INK,
            bg=CARD,
        )
        self.file_name.pack(anchor="w", padx=20, pady=(18, 2))
        self.file_path = tk.Label(
            self.drop,
            text="Chọn hoặc kéo thả file .docx",
            font=("Helvetica Neue", 11),
            fg=MUTED,
            bg=CARD,
            wraplength=400,
            justify="left",
        )
        self.file_path.pack(anchor="w", padx=20, pady=(0, 16))

        btn_row = tk.Frame(self.root, bg=BG)
        btn_row.pack(fill="x", padx=28, pady=(16, 0))

        self.btn_open = tk.Button(
            btn_row,
            text="Mở file .docx",
            font=("Helvetica Neue", 14, "bold"),
            fg="#FFFFFF",
            bg=ACCENT,
            activebackground="#085C42",
            activeforeground="#FFFFFF",
            relief="flat",
            padx=18,
            pady=12,
            command=self.pick_file,
            cursor="hand2",
        )
        self.btn_open.pack(side="left", fill="x", expand=True)

        self.status = tk.Frame(self.root, bg=CARD, highlightbackground=LINE, highlightthickness=1)
        self.status.pack(fill="both", expand=True, padx=28, pady=(18, 0))

        self.badge = tk.Label(
            self.status,
            text="CHƯA BẢO VỆ",
            font=("Helvetica Neue", 12, "bold"),
            fg=MUTED,
            bg="#F2F4F7",
            padx=10,
            pady=6,
        )
        self.badge.pack(anchor="w", padx=18, pady=(18, 8))

        self.status_title = tk.Label(
            self.status,
            text="Chọn một tài liệu để bắt đầu",
            font=("Helvetica Neue", 15, "bold"),
            fg=INK,
            bg=CARD,
            wraplength=400,
            justify="left",
        )
        self.status_title.pack(anchor="w", padx=18)

        self.status_body = tk.Label(
            self.status,
            text="File gốc được sao lưu .bak một lần,\nrồi chính file đó được gài canary.",
            font=("Helvetica Neue", 12),
            fg=MUTED,
            bg=CARD,
            justify="left",
            wraplength=400,
        )
        self.status_body.pack(anchor="w", padx=18, pady=(6, 8))

        self.face_label = tk.Label(
            self.status,
            text="Camera trước: sẽ tự chụp khi FIM đỏ",
            font=("Helvetica Neue", 11),
            fg=MUTED,
            bg=CARD,
        )
        self.face_label.pack(anchor="w", padx=18, pady=(0, 16))
        self._face_photo = None

        action = tk.Frame(self.root, bg=BG)
        action.pack(fill="x", padx=28, pady=(14, 8))

        self.btn_word = tk.Button(
            action,
            text="Mở bằng Word",
            font=("Helvetica Neue", 13),
            fg=INK,
            bg=CARD,
            relief="flat",
            highlightbackground=LINE,
            padx=12,
            pady=10,
            command=self.open_word,
            state="disabled",
        )
        self.btn_word.pack(side="left", fill="x", expand=True, padx=(0, 8))

        self.watch_var = tk.BooleanVar(value=True)
        self.chk_watch = tk.Checkbutton(
            action,
            text="Canh sửa file",
            font=("Helvetica Neue", 13),
            fg=INK,
            bg=BG,
            variable=self.watch_var,
            command=self.toggle_watch,
            state="disabled",
        )
        self.chk_watch.pack(side="left")

        owner = tk.Frame(self.root, bg=BG)
        owner.pack(fill="x", padx=28, pady=(8, 0))

        self.btn_unlock = tk.Button(
            owner,
            text="Tôi là chủ — cho phép sửa",
            font=("Helvetica Neue", 13, "bold"),
            fg="#FFFFFF",
            bg=BLUE,
            activebackground="#1849A9",
            activeforeground="#FFFFFF",
            relief="flat",
            padx=12,
            pady=10,
            command=self.unlock_for_owner,
            state="disabled",
            cursor="hand2",
        )
        self.btn_unlock.pack(side="left", fill="x", expand=True, padx=(0, 8))

        self.btn_lock = tk.Button(
            owner,
            text="Khóa lại",
            font=("Helvetica Neue", 13, "bold"),
            fg="#FFFFFF",
            bg=ACCENT,
            activebackground="#085C42",
            activeforeground="#FFFFFF",
            relief="flat",
            padx=12,
            pady=10,
            command=self.relock_after_owner,
            state="disabled",
            cursor="hand2",
        )
        self.btn_lock.pack(side="left", fill="x", expand=True)

        self.watch_hint = tk.Label(
            self.root,
            text="Chưa canh. App tự mở file và theo dõi Word.",
            font=("Helvetica Neue", 11),
            fg=MUTED,
            bg=BG,
        )
        self.watch_hint.pack(pady=(8, 20))

    def set_badge(self, text: str, fg: str, bg: str) -> None:
        self.badge.configure(text=text, fg=fg, bg=bg)

    def pick_file(self) -> None:
        chosen = filedialog.askopenfilename(
            title="Chọn tài liệu Word",
            filetypes=[("Word document", "*.docx"), ("Tất cả", "*.*")],
        )
        if chosen:
            self.load_file(Path(chosen))

    def load_file(self, path: Path) -> None:
        path = path.expanduser().resolve()
        if not path.is_file():
            messagebox.showerror("Lỗi", f"Không thấy file:\n{path}")
            return
        if path.suffix.lower() != ".docx":
            messagebox.showerror("Sai loại file", "Chỉ nhận file .docx")
            return
        self.path = path
        self.file_name.configure(text=path.name)
        self.file_path.configure(text=str(path))
        self.btn_word.configure(state="normal")
        self.chk_watch.configure(state="normal")
        self.btn_unlock.configure(state="normal")
        self.btn_lock.configure(state="disabled")
        self.owner_unlocked = False
        self.notify_once = False
        self.alerted = False
        self.exfil_alerted.clear()
        try:
            self.protect_file()
        except Exception as exc:
            self.set_badge("LỖI", RED, RED_BG)
            self.status_title.configure(text="Không bảo vệ được file này")
            self.status_body.configure(text=str(exc))
            messagebox.showerror("Không bảo vệ được", str(exc))

    def _show_watching_ok(self, title: str, extra: str) -> None:
        assert self.path is not None
        tag = canary_of(self.path)
        locked = is_write_locked(self.path)
        if locked:
            lock_line = (
                "File đang khóa ghi — Word không lưu đè được.\n"
                "Bấm «Mở bằng Word» để mở khóa bẫy, rồi sửa + Cmd+S."
            )
            badge, fg, bg = "ĐÃ KHÓA", GREEN, GREEN_BG
        else:
            lock_line = (
                "File ghi được. Mở Word, sửa bất kỳ chữ, Cmd+S — app sẽ báo đỏ.\n"
                "Cũng canh Save As / ZIP trên Desktop, Documents, Downloads."
            )
            badge, fg, bg = "ĐANG CANH", GREEN, GREEN_BG
        self.set_badge(badge, fg, bg)
        self.status_title.configure(text=title)
        self.status_body.configure(
            text=f"{extra}\n{lock_line}\n\nCanary:\n{tag or '(không đọc được)'}"
        )

    def protect_file(self) -> None:
        assert self.path is not None
        path = self.path
        file_write_unlock(path)
        if is_protected(path):
            self.alerted = False
            file_write_unlock(path)
            self._capture_baseline()
            self._show_watching_ok(
                "File đã có thủy vân — đang canh FIM",
                "Gõ chữ trong Word — app tự báo, không cần đợi Cmd+S.",
            )
            self.start_watch()
            return

        backup = path.with_suffix(path.suffix + ".bak")
        if not backup.exists():
            shutil.copy2(path, backup)

        user = current_user()
        ip = local_ip()
        when = datetime.now().strftime("%Y-%m-%d_%H:%M")
        tag = f"CANARY_ID:{user}|FILE:{path.stem}|IP:{ip}|TIME:{when}"
        cmd_wrap(
            path,
            path,
            tag,
            source_name=path.name,
            user=user,
            ip=ip,
            org="Protected Document",
            when=when,
        )
        self.alerted = False
        file_write_unlock(path)
        self._capture_baseline()
        shown = canary_of(path)
        self._show_watching_ok(
            "Đã gài canary — đang canh FIM",
            f"Sao lưu: {backup.name}\nThủy vân: {shown}",
        )
        self.start_watch()

    def _audit(self, action: str) -> None:
        if not self.path:
            return
        line = f"{datetime.now():%Y-%m-%d %H:%M:%S} | {action} | {current_user()} | {self.path.name}\n"
        log = self.path.with_name(self.path.name + ".audit.log")
        try:
            with log.open("a", encoding="utf-8") as fh:
                fh.write(line)
        except OSError:
            pass

    def unlock_for_owner(self) -> None:
        if not self.path:
            return
        ok = messagebox.askyesno(
            "Sửa hợp lệ",
            "Mở khóa GHI file (bỏ Finder Locked).\n\n"
            "Sửa trong Word → Cmd+S → đóng Word → bấm «Khóa lại».\n"
            "Canary giữ nguyên. FIM tạm tắt trong lúc bạn sửa.",
        )
        if not ok:
            return
        file_write_unlock(self.path)
        self.owner_unlocked = True
        self.alerted = False
        self.watching = False
        self.watch_var.set(False)
        self.btn_unlock.configure(state="disabled")
        self.btn_lock.configure(state="normal")
        self.set_badge("CHỦ ĐANG SỬA", AMBER, AMBER_BG)
        self.status_title.configure(text="Đã mở khóa ghi — đang sửa hợp lệ")
        self.status_body.configure(
            text="File ghi được. Sửa xong, đóng Word, rồi bấm Khóa lại.\n"
            "Nếu không khóa, file vẫn sửa tự do."
        )
        self._audit("OWNER_UNLOCK")
        self.open_word()

    def relock_after_owner(self) -> None:
        if not self.path or not self.path.is_file():
            messagebox.showerror("Lỗi", "Không thấy file để khóa lại.")
            return
        file_write_unlock(self.path)
        if not is_protected(self.path):
            try:
                self.protect_file()
            except Exception as exc:
                messagebox.showerror("Không gài lại canary", str(exc))
                return
        self._capture_baseline()
        file_write_lock(self.path)
        self.owner_unlocked = False
        self.alerted = False
        self.watch_var.set(True)
        self.btn_unlock.configure(state="normal")
        self.btn_lock.configure(state="disabled")
        self._show_watching_ok(
            "Đã khóa ghi sau lần sửa hợp lệ",
            "Hash mới đã ghi. Lần sửa Word tiếp theo (sau khi mở khóa bẫy) sẽ báo động.",
        )
        self._audit(f"OWNER_RESEAL sha256={self.baseline[:16]}…")
        self.start_watch()
        if not is_write_locked(self.path):
            messagebox.showwarning(
                "Chưa khóa ghi",
                "Word có thể đang giữ file. Đóng Word rồi bấm Khóa lại lần nữa.",
            )

    def open_word(self) -> None:
        if not self.path:
            return
        # Mở khóa ghi để Word Cmd+S được — FIM vẫn chạy (bẫy).
        if not self.owner_unlocked:
            file_write_unlock(self.path)
            self.notify_once = False
            self.alerted = False
            self._show_watching_ok(
                "Đã mở Word — đang canh Cmd+S",
                "Sửa chữ bất kỳ rồi Cmd+S. Đừng Save As sang file khác nếu muốn thấy FIM đỏ ngay.",
            )
            self.start_watch()
        app = word_app()
        if app:
            subprocess.Popen(["open", "-a", app, str(self.path)])
        else:
            subprocess.Popen(["open", str(self.path)])
        self._audit(f"OPEN_WORD app={app or 'default'}")

    def toggle_watch(self) -> None:
        if self.watch_var.get():
            self.start_watch()
        else:
            self.watching = False

    def _capture_baseline(self) -> None:
        if not self.path or not self.path.is_file():
            return
        try:
            self.baseline = sha256_file(self.path)
            self.baseline_mtime, self.baseline_size = file_stat(self.path)
            self.baseline_inode = self.path.stat().st_ino
        except OSError:
            return
        self.armed_at = time.time() + 1.2
        self.word_dirty_since = 0.0
        try:
            self.origin_tag = canary_of(self.path)
        except Exception:
            self.origin_tag = ""
        self._next_copy_scan = time.time() + 3.0

    def _poll_handoff(self) -> None:
        try:
            if OPEN_FLAG.is_file():
                text = OPEN_FLAG.read_text(encoding="utf-8").strip()
                try:
                    OPEN_FLAG.unlink()
                except OSError:
                    pass
                p = Path(text).expanduser()
                if p.is_file():
                    if not self.path or p.resolve() != self.path.resolve():
                        self.load_file(p)
                    else:
                        self.notify_once = False
                        self.alerted = False
                        file_write_unlock(p)
                        self._capture_baseline()
                        self.start_watch()
                        self.open_word()
        except Exception:
            pass
        try:
            self.root.after(400, self._poll_handoff)
        except tk.TclError:
            pass

    def _word_poll_loop(self) -> None:
        while True:
            try:
                if self.watching and self.path and not self.owner_unlocked:
                    self.word_dirty_flag = bool(word_doc_dirty(self.path.name))
                    self.word_holds_file = word_is_running()
                else:
                    self.word_dirty_flag = False
                    self.word_holds_file = False
            except Exception:
                self.word_dirty_flag = False
            time.sleep(0.5)

    def start_watch(self) -> None:
        if not self.path or not self.watch_var.get():
            return
        self.watching = True
        self.watch_started_at = time.time()
        self.skip_paths = {str(self.path.resolve())}
        bak = self.path.with_suffix(self.path.suffix + ".bak")
        if bak.is_file():
            self.skip_paths.add(str(bak.resolve()))
        self._tick()

    def _capture_and_show_face(self) -> Path | None:
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        dest = Path(f"/tmp/dfir_front_{stamp}.jpg")
        if self.path:
            dest = self.path.with_name(f"{self.path.stem}_EV-FACE_{stamp}.jpg")
        shot = capture_front_camera(dest)
        if not shot:
            self.face_label.configure(
                image="",
                text="Không chụp được camera — cấp quyền Camera cho Python / Terminal.",
                fg=RED,
            )
            return None
        preview = front_cam.to_png_preview(shot, 320)
        if preview:
            try:
                self._face_photo = tk.PhotoImage(file=str(preview))
                self.face_label.configure(image=self._face_photo, text="")
            except tk.TclError:
                self.face_label.configure(text=f"Đã chụp mặt: {shot.name}", fg=RED)
        else:
            self.face_label.configure(text=f"Đã chụp mặt: {shot.name}", fg=RED)
        self._audit(f"FACE_CAPTURE {shot}")
        try:
            subprocess.Popen(["open", "-g", str(shot)])
        except OSError:
            pass
        return shot

    def _raise_alert(self, kind: str, title: str, body: str, imsg: str) -> None:
        self.set_badge(kind, RED, RED_BG)
        self.status_title.configure(text=title)
        self.status_body.configure(text=body)
        if self.notify_once:
            return
        self.notify_once = True
        self.alerted = True
        self.root.bell()
        self.root.lift()
        try:
            self.root.attributes("-topmost", True)
            self.root.after(800, lambda: self.root.attributes("-topmost", False))
        except tk.TclError:
            pass
        shot = self._capture_and_show_face()
        mac_notify(title, body)
        send_imessage_async(imsg, shot)
        extra = ""
        if shot:
            extra = f"\n\nĐã chụp mặt: {shot.name}"
        messagebox.showwarning(title, body + extra)

    def _fire_tamper(self, why: str) -> None:
        if not self.path:
            return
        tag = canary_of(self.path)
        self._audit(f"FIM_ALERT {why}")
        self._raise_alert(
            "BỊ SỬA — CANARY CÒN",
            "Phát hiện chỉnh sửa",
            f"{self.path.name}\n{why}\n\nCanary vẫn còn:\n{tag or '(không đọc được)'}",
            f"CẢNH BÁO FIM: {self.path.name} bi sua! {why} Canary: {tag}",
        )

    def _local_file_changed(self) -> str:
        """Chỉ stat — không mở nội dung file, để Word Save không bị 'in use'."""
        if not self.path or not self.path.is_file():
            return ""
        try:
            mt, sz = file_stat(self.path)
            ino = self.path.stat().st_ino
        except OSError:
            return ""
        if self.baseline_inode and ino != self.baseline_inode:
            return "Word đã lưu (inode đổi)"
        if self.baseline_size and sz != self.baseline_size:
            return "Kích thước file đổi (Word đã lưu)"
        if self.baseline_mtime and mt != self.baseline_mtime:
            return "Word đã lưu (mtime đổi)"
        return ""

    def _tick(self) -> None:
        if not self.watching or not self.path:
            return
        try:
            HEARTBEAT.write_text(f"{time.time()} {self.path.name}\n", encoding="utf-8")
        except OSError:
            pass
        try:
            if self.owner_unlocked:
                self.watch_hint.configure(text="Chủ đang sửa — FIM tạm tắt.")
                self.root.after(400, self._tick)
                return
            if time.time() >= self.armed_at and not self.notify_once:
                reason = self._local_file_changed()
                if reason:
                    self._fire_tamper(reason)
                else:
                    dirty = self.word_dirty_flag
                    if dirty:
                        if not self.word_dirty_since:
                            self.word_dirty_since = time.time()
                        elif time.time() - self.word_dirty_since >= 0.6:
                            self._fire_tamper("Đang sửa trong Word (chưa lưu)")
                    else:
                        self.word_dirty_since = 0.0
                    if not self.notify_once and time.time() >= self._next_copy_scan:
                        self._next_copy_scan = time.time() + 3.0
                        hit = fim_detect.check(
                            origin=self.path,
                            baseline=self.baseline,
                            since=self.watch_started_at,
                            skip=self.skip_paths | self.exfil_alerted,
                            skip_hash=True,
                            origin_tag=self.origin_tag,
                        )
                        if hit:
                            self.exfil_alerted.add(hit.key)
                            kind = "EXFIL ZIP" if hit.kind == "ZIP" else "EXFIL COPY"
                            title = (
                                "Phát hiện file bị nén ZIP"
                                if hit.kind == "ZIP"
                                else "Phát hiện bản sao tài liệu"
                            )
                            self._raise_alert(
                                kind,
                                title,
                                f"{hit.path}\n\n{hit.detail}\nThủy vân canary vẫn còn.",
                                f"CẢNH BÁO EXFIL: {hit.detail}",
                            )
            hold = "Word đang mở file" if self.word_holds_file else "chưa thấy Word mở file"
            self.watch_hint.configure(
                text=f"ĐANG CANH {self.path.name} — {datetime.now():%H:%M:%S} — {hold}"
            )
        except Exception as exc:
            self.watch_hint.configure(text=f"Canh lỗi: {exc}")
        try:
            self.root.after(400, self._tick)
        except tk.TclError:
            pass

    def run(self) -> None:
        self.root.mainloop()


def argv_docx() -> Path | None:
    for arg in sys.argv[1:]:
        if arg.startswith("-psn"):
            continue
        p = Path(arg)
        if p.suffix.lower() == ".docx":
            return p
    return None


if __name__ == "__main__":
    ProtectApp(argv_docx() or default_docx()).run()
