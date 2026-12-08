"""
server.py - Host Server for LAN Study Hub (Chat + Mini-FTP + Campus Wi-Fi Access Control).

Run this on the teacher's or host student's laptop:
    python server.py

Main Functions / Responsibilities:
- StudyHubServer.start()               : Opens Control (5000) & Data (5001) TCP ports.
- StudyHubServer.authenticate_client() : Enforces Room PIN + Class Roster + Duplicate Check.
- StudyHubServer.handle_client()       : Handles CHAT, DM, LIST, REQ_UPLOAD, REQ_DOWNLOAD.
- StudyHubServer.handle_data_client()  : Streams binary FTP file data over Port 5001.
- StudyHubServer.kick_student()        : Disconnects and optionally bans an unauthorized IP.
- ServerGUI                            : Tkinter dashboard for live monitoring.
"""

import ctypes
import os
import secrets
import socket
import threading
import time
import tkinter as tk
from tkinter import messagebox, scrolledtext

from protocol import (
    BUFFER_SIZE,
    CONTROL_PORT,
    DATA_PORT,
    compute_sha256,
    format_size,
    get_local_ip,
    recv_json,
    send_json,
)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
FILES_DIR = os.path.join(BASE_DIR, "server_files")
ROSTER_FILE = os.path.join(BASE_DIR, "allowed_students.txt")
MAX_AUTH_FAILURES = 3
MAX_FILE_BYTES = 100 * 1024 * 1024  # 100 MB safety limit


def generate_room_pin() -> str:
    """Generate a simple 6-character classroom passcode like 'CN4821'."""
    digits = "".join(str(secrets.randbelow(10)) for _ in range(4))
    return f"CN{digits}"


class StudyHubServer:
    """Core TCP server managing Control (chat/auth) and Data (FTP) channels."""

    def __init__(self, room_pin: str, enforce_whitelist: bool = True, on_event=None):
        os.makedirs(FILES_DIR, exist_ok=True)
        self.room_pin = room_pin.strip()
        self.enforce_whitelist = enforce_whitelist
        self.on_event = on_event  # Callback to notify the Tkinter GUI

        self.running = False
        self.control_sock: socket.socket | None = None
        self.data_sock: socket.socket | None = None

        self.lock = threading.Lock()
        self.clients: dict[str, dict] = {}          # student_id -> {"conn": sock, "ip": str}
        self.blocked_ips: set[str] = set()          # Auto-banned or kicked IPs
        self.failed_attempts: dict[str, int] = {}   # ip -> failed auth counter
        self.pending_transfers: dict[str, dict] = {}  # one-time FTP data tokens

    # ------------------------------------------------------------------
    # Logging & State Helpers
    # ------------------------------------------------------------------
    def log(self, tag: str, message: str) -> None:
        timestamp = time.strftime("%H:%M:%S")
        line = f"[{timestamp}] [{tag}] {message}"
        if self.on_event:
            self.on_event("log", line)
        else:
            print(line)

    def notify_ui(self, event_type: str, data=None) -> None:
        if self.on_event:
            self.on_event(event_type, data)

    def load_whitelist(self) -> dict[str, str]:
        """Read allowed_students.txt -> {lowercase_id: display_id}."""
        allowed: dict[str, str] = {}
        if not os.path.exists(ROSTER_FILE):
            return allowed
        with open(ROSTER_FILE, "r", encoding="utf-8") as f:
            for raw_line in f:
                entry = raw_line.strip()
                if entry and not entry.startswith("#"):
                    allowed[entry.lower()] = entry
        return allowed

    def list_shared_files(self) -> list[dict]:
        """Return metadata for every file currently stored in server_files/."""
        items = []
        for name in sorted(os.listdir(FILES_DIR)):
            path = os.path.join(FILES_DIR, name)
            if os.path.isfile(path) and not name.endswith(".part"):
                items.append({
                    "name": name,
                    "size": os.path.getsize(path),
                    "sha256": compute_sha256(path),
                })
        return items

    def get_online_users(self) -> list[str]:
        with self.lock:
            return sorted(self.clients.keys())

    # ------------------------------------------------------------------
    # Server Lifecycle (Open Ports & Accept Connections)
    # ------------------------------------------------------------------
    def start(self, host: str = "0.0.0.0", control_port: int = CONTROL_PORT, data_port: int = DATA_PORT) -> tuple[int, int]:
        """Bind Control & Data TCP sockets and begin accepting clients."""
        self.control_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.control_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.control_sock.bind((host, control_port))
        self.control_sock.listen(20)

        self.data_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.data_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.data_sock.bind((host, data_port))
        self.data_sock.listen(20)

        self.control_port = self.control_sock.getsockname()[1]
        self.data_port = self.data_sock.getsockname()[1]
        self.running = True

        threading.Thread(target=self.accept_control_loop, daemon=True).start()
        threading.Thread(target=self.accept_data_loop, daemon=True).start()

        self.log("SERVER", f"Listening on Control TCP:{self.control_port} & Data TCP:{self.data_port}")
        self.log("SECURITY", f"Room PIN = {self.room_pin} | Whitelist = {'ON' if self.enforce_whitelist else 'OFF'}")
        return self.control_port, self.data_port

    def stop(self) -> None:
        """Close all active client sockets and shut down server ports."""
        self.running = False
        with self.lock:
            for info in self.clients.values():
                try:
                    info["conn"].close()
                except OSError:
                    pass
            self.clients.clear()

        for sock in (self.control_sock, self.data_sock):
            if sock:
                try:
                    sock.close()
                except OSError:
                    pass
        self.log("SERVER", "Server stopped cleanly.")

    def accept_control_loop(self) -> None:
        """Accept incoming student connections on Control Port (5000)."""
        while self.running and self.control_sock:
            try:
                conn, addr = self.control_sock.accept()
            except OSError:
                break

            ip = addr[0]
            with self.lock:
                is_banned = ip in self.blocked_ips
            if is_banned:
                self.log("BLOCKED", f"Dropped connection from banned IP {ip}")
                conn.close()
                continue

            threading.Thread(target=self.handle_client, args=(conn, addr), daemon=True).start()

    def accept_data_loop(self) -> None:
        """Accept incoming file transfer streams on Data Port (5001)."""
        while self.running and self.data_sock:
            try:
                conn, addr = self.data_sock.accept()
            except OSError:
                break

            ip = addr[0]
            with self.lock:
                is_banned = ip in self.blocked_ips
            if is_banned:
                conn.close()
                continue

            threading.Thread(target=self.handle_data_client, args=(conn, addr), daemon=True).start()

    # ------------------------------------------------------------------
    # Authentication & Access Control
    # ------------------------------------------------------------------
    def _record_auth_failure(self, ip: str, reason: str) -> bool:
        """Track failed logins per IP; ban IP after MAX_AUTH_FAILURES."""
        with self.lock:
            count = self.failed_attempts.get(ip, 0) + 1
            self.failed_attempts[ip] = count
            banned_now = count >= MAX_AUTH_FAILURES
            if banned_now:
                self.blocked_ips.add(ip)

        self.log("AUTH FAIL", f"{ip} rejected ({reason}) [{count}/{MAX_AUTH_FAILURES}]")
        if banned_now:
            self.log("IP BANNED", f"{ip} auto-banned after {MAX_AUTH_FAILURES} failed attempts")
            self.notify_ui("bans")
        return banned_now

    def authenticate_client(self, conn: socket.socket, ip: str, rx_buffer: bytearray) -> str | None:
        """
        Verify Room PIN, Class Whitelist, and Duplicate Login before granting access.
        Returns the accepted student_id, or None if rejected.
        """
        conn.settimeout(5.0)  # Prevent idle unauthenticated connections
        try:
            packet = recv_json(conn, rx_buffer)
        except (OSError, ValueError):
            return None
        finally:
            try:
                conn.settimeout(None)
            except OSError:
                pass

        if not packet or packet.get("type") != "AUTH":
            return None

        student_id = str(packet.get("student_id", "")).strip()
        pin = str(packet.get("pin", "")).strip()

        if not student_id:
            send_json(conn, {"type": "AUTH_FAIL", "reason": "Student ID cannot be empty."})
            return None

        # Check 1: Room PIN (blocks other batches on the same campus Wi-Fi)
        if pin != self.room_pin:
            banned = self._record_auth_failure(ip, f"wrong PIN by '{student_id}'")
            msg = "Wrong Room PIN. Your IP is now blocked." if banned else "Wrong Room PIN."
            send_json(conn, {"type": "AUTH_FAIL", "reason": msg})
            return None

        # Check 2: Class Roster Whitelist
        if self.enforce_whitelist:
            allowed = self.load_whitelist()
            canonical = allowed.get(student_id.lower())
            if not canonical:
                self._record_auth_failure(ip, f"ID '{student_id}' not in allowed_students.txt")
                send_json(conn, {
                    "type": "AUTH_FAIL",
                    "reason": f"ID '{student_id}' is not in the class whitelist (allowed_students.txt).",
                })
                return None
            student_id = canonical

        # Check 3: Prevent duplicate / spoofed logins for an already-online student
        with self.lock:
            existing_lower = {uid.lower() for uid in self.clients}
            if student_id.lower() in existing_lower:
                send_json(conn, {"type": "AUTH_FAIL", "reason": f"'{student_id}' is already connected."})
                return None
            self.clients[student_id] = {"conn": conn, "ip": ip}
            self.failed_attempts.pop(ip, None)

        send_json(conn, {
            "type": "AUTH_OK",
            "student_id": student_id,
            "users": self.get_online_users(),
            "files": self.list_shared_files(),
        })
        self.log("AUTH OK", f"{student_id} joined from {ip}")
        self.notify_ui("users")
        self.broadcast({"type": "SYS", "text": f"{student_id} joined the study hub."}, exclude=student_id)
        self.broadcast({"type": "USER_LIST", "users": self.get_online_users()})
        return student_id

    # ------------------------------------------------------------------
    # Control Channel Handler (Chat, DM, FTP Commands)
    # ------------------------------------------------------------------
    def broadcast(self, payload: dict, exclude: str | None = None) -> None:
        """Send a JSON control/chat message to all connected students."""
        with self.lock:
            targets = [(uid, info["conn"]) for uid, info in self.clients.items() if uid != exclude]

        for uid, sock in targets:
            try:
                send_json(sock, payload)
            except OSError:
                self.log("WARN", f"Failed sending to {uid}")

    def handle_client(self, conn: socket.socket, addr: tuple[str, int]) -> None:
        """Per-client thread handling authentication and all control commands."""
        ip = addr[0]
        rx_buffer = bytearray()
        student_id = None

        try:
            student_id = self.authenticate_client(conn, ip, rx_buffer)
            if not student_id:
                return

            while self.running:
                packet = recv_json(conn, rx_buffer)
                if packet is None:
                    break
                self._process_command(student_id, ip, conn, packet)
        except (OSError, ValueError):
            pass
        finally:
            if student_id:
                with self.lock:
                    removed = self.clients.pop(student_id, None)
                if removed:
                    self.log("LEAVE", f"{student_id} disconnected.")
                    self.notify_ui("users")
                    self.broadcast({"type": "SYS", "text": f"{student_id} left the study hub."})
                    self.broadcast({"type": "USER_LIST", "users": self.get_online_users()})
            try:
                conn.close()
            except OSError:
                pass

    def _process_command(self, student_id: str, ip: str, conn: socket.socket, packet: dict) -> None:
        """Route one JSON command received on Control Port (5000)."""
        cmd = packet.get("type", "")

        if cmd == "CHAT":
            text = str(packet.get("text", "")).strip()
            if text:
                self.log("CHAT", f"{student_id}: {text}")
                self.broadcast({"type": "CHAT", "sender": student_id, "text": text})

        elif cmd == "DM":
            target = str(packet.get("target", "")).strip()
            text = str(packet.get("text", "")).strip()
            if not target or not text:
                return
            with self.lock:
                target_info = self.clients.get(target)
            if not target_info:
                send_json(conn, {"type": "ERROR", "text": f"User '{target}' is not online."})
                return
            dm_packet = {"type": "DM", "sender": student_id, "target": target, "text": text}
            send_json(target_info["conn"], dm_packet)
            if target != student_id:
                send_json(conn, dm_packet)
            self.log("DM", f"{student_id} -> {target}: {text}")

        elif cmd == "LIST":
            send_json(conn, {"type": "FILE_LIST", "files": self.list_shared_files()})

        elif cmd == "REQ_UPLOAD":
            raw_name = str(packet.get("filename", ""))
            safe_name = os.path.basename(raw_name).strip()
            size = int(packet.get("size", -1))
            sha256 = str(packet.get("sha256", "")).strip()

            if not safe_name or size < 0 or size > MAX_FILE_BYTES or len(sha256) != 64:
                send_json(conn, {"type": "ERROR", "text": "Invalid upload metadata or file too large (max 100 MB)."})
                return

            token = secrets.token_hex(8)
            with self.lock:
                self.pending_transfers[token] = {
                    "mode": "UPLOAD",
                    "student_id": student_id,
                    "ip": ip,
                    "filename": safe_name,
                    "size": size,
                    "sha256": sha256,
                }
            send_json(conn, {
                "type": "UPLOAD_READY",
                "token": token,
                "filename": safe_name,
                "data_port": self.data_port,
            })

        elif cmd == "REQ_DOWNLOAD":
            safe_name = os.path.basename(str(packet.get("filename", ""))).strip()
            filepath = os.path.join(FILES_DIR, safe_name)
            if not safe_name or not os.path.isfile(filepath):
                send_json(conn, {"type": "ERROR", "text": f"File '{safe_name}' not found on server."})
                return

            size = os.path.getsize(filepath)
            sha256 = compute_sha256(filepath)
            token = secrets.token_hex(8)
            with self.lock:
                self.pending_transfers[token] = {
                    "mode": "DOWNLOAD",
                    "student_id": student_id,
                    "ip": ip,
                    "filename": safe_name,
                    "size": size,
                    "sha256": sha256,
                }
            send_json(conn, {
                "type": "DOWNLOAD_READY",
                "token": token,
                "filename": safe_name,
                "size": size,
                "sha256": sha256,
                "data_port": self.data_port,
            })

    # ------------------------------------------------------------------
    # Data Channel Handler (Port 5001 - Raw FTP File Streaming)
    # ------------------------------------------------------------------
    def handle_data_client(self, conn: socket.socket, addr: tuple[str, int]) -> None:
        """Handle one authorized binary file upload or download on Port 5001."""
        rx_buffer = bytearray()
        try:
            conn.settimeout(15.0)
            header = recv_json(conn, rx_buffer)
            if not header or "token" not in header:
                return

            token = str(header["token"])
            with self.lock:
                transfer = self.pending_transfers.pop(token, None)

            if not transfer or transfer["ip"] != addr[0]:
                self.log("DATA WARN", f"Invalid or mismatched FTP token from {addr[0]}")
                return

            if transfer["mode"] == "UPLOAD":
                self._receive_file_stream(conn, rx_buffer, transfer)
            elif transfer["mode"] == "DOWNLOAD":
                self._send_file_stream(conn, transfer)
        except (OSError, ValueError) as exc:
            self.log("DATA ERR", f"FTP stream error from {addr[0]}: {exc}")
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _receive_file_stream(self, conn: socket.socket, rx_buffer: bytearray, transfer: dict) -> None:
        """Receive exact file bytes in 4096-byte chunks and verify SHA-256."""
        filename = transfer["filename"]
        expected_size = transfer["size"]
        expected_sha = transfer["sha256"]
        student_id = transfer["student_id"]

        part_path = os.path.join(FILES_DIR, f"{filename}.{secrets.token_hex(4)}.part")
        final_path = os.path.join(FILES_DIR, filename)

        received = 0
        with open(part_path, "wb") as f:
            # Write any leftover bytes that arrived right after the JSON header line
            if rx_buffer:
                take = min(len(rx_buffer), expected_size)
                f.write(rx_buffer[:take])
                received += take
                del rx_buffer[:take]

            while received < expected_size:
                chunk = conn.recv(min(BUFFER_SIZE, expected_size - received))
                if not chunk:
                    break
                f.write(chunk)
                received += len(chunk)

        if received != expected_size:
            os.remove(part_path)
            self._notify_student(student_id, {"type": "ERROR", "text": f"Upload incomplete for '{filename}'."})
            return

        actual_sha = compute_sha256(part_path)
        if actual_sha != expected_sha:
            os.remove(part_path)
            self.log("CORRUPT", f"SHA-256 mismatch on upload '{filename}' by {student_id}")
            self._notify_student(student_id, {"type": "ERROR", "text": f"Checksum failed for '{filename}'!"})
            return

        os.replace(part_path, final_path)
        self.log("FTP UPLOAD", f"{student_id} uploaded '{filename}' ({format_size(expected_size)}) [SHA256 OK]")
        self.notify_ui("files")
        self.broadcast({"type": "SYS", "text": f"{student_id} shared file '{filename}' ({format_size(expected_size)})."})
        self.broadcast({"type": "FILE_LIST", "files": self.list_shared_files()})

    def _send_file_stream(self, conn: socket.socket, transfer: dict) -> None:
        """Stream requested file bytes in 4096-byte chunks over Port 5001."""
        filename = transfer["filename"]
        student_id = transfer["student_id"]
        filepath = os.path.join(FILES_DIR, filename)

        with open(filepath, "rb") as f:
            while True:
                chunk = f.read(BUFFER_SIZE)
                if not chunk:
                    break
                conn.sendall(chunk)

        self.log("FTP DOWNLOAD", f"{student_id} downloaded '{filename}' ({format_size(transfer['size'])})")

    def _notify_student(self, student_id: str, payload: dict) -> None:
        with self.lock:
            info = self.clients.get(student_id)
        if info:
            try:
                send_json(info["conn"], payload)
            except OSError:
                pass

    # ------------------------------------------------------------------
    # Host Moderation (Kick / Ban / Unban)
    # ------------------------------------------------------------------
    def kick_student(self, student_id: str, ban_ip: bool = True) -> None:
        """Disconnect an active student and optionally ban their IP."""
        with self.lock:
            info = self.clients.pop(student_id, None)
            if not info:
                return
            ip = info["ip"]
            if ban_ip:
                self.blocked_ips.add(ip)

        try:
            send_json(info["conn"], {"type": "ERROR", "text": "You were removed by the host."})
        except OSError:
            pass
        try:
            info["conn"].close()
        except OSError:
            pass

        action = "kicked & IP-banned" if ban_ip else "kicked"
        self.log("MODERATE", f"{student_id} ({ip}) was {action}.")
        self.notify_ui("users")
        self.notify_ui("bans")
        self.broadcast({"type": "SYS", "text": f"{student_id} was removed by the host."})
        self.broadcast({"type": "USER_LIST", "users": self.get_online_users()})

    def clear_bans(self) -> None:
        with self.lock:
            self.blocked_ips.clear()
            self.failed_attempts.clear()
        self.log("SECURITY", "Cleared all banned IPs.")
        self.notify_ui("bans")


# ======================================================================
# Tkinter Host Dashboard (Modern Flat Layout)
# ======================================================================
class ServerGUI:
    """Visual control panel for the host/teacher running LAN Study Hub."""

    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("LAN Study Hub — Host Server")
        self.root.geometry("1080x640")
        self.root.minsize(960, 540)
        self.root.configure(bg="#f1f5f9")

        self.server: StudyHubServer | None = None
        self.pin_var = tk.StringVar(value=generate_room_pin())
        self.whitelist_var = tk.BooleanVar(value=True)
        self.status_var = tk.StringVar(value="Server stopped — click Start Server to begin")
        self.ban_count_var = tk.StringVar(value="Blocked IPs: 0")

        self._build_ui()
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

    def _make_card(self, parent: tk.Widget, title: str, subtitle: str = "") -> tk.Frame:
        """Create a modern bordered white card with a clean header."""
        outer = tk.Frame(parent, bg="#ffffff", highlightbackground="#cbd5e1", highlightthickness=1)
        header = tk.Frame(outer, bg="#f8fafc", padx=12, pady=8)
        header.pack(fill="x")
        tk.Label(header, text=title, bg="#f8fafc", fg="#0f172a", font=("Segoe UI", 10, "bold")).pack(side="left")
        if subtitle:
            tk.Label(header, text=subtitle, bg="#f8fafc", fg="#64748b", font=("Segoe UI", 8)).pack(side="right")
        tk.Frame(outer, bg="#e2e8f0", height=1).pack(fill="x")
        content = tk.Frame(outer, bg="#ffffff", padx=10, pady=10)
        content.pack(fill="both", expand=True)
        return outer, content

    def _make_button(self, parent: tk.Widget, text: str, bg: str, active_bg: str, command, fg: str = "#ffffff") -> tk.Button:
        """Create a flat modern button with comfortable padding."""
        return tk.Button(
            parent,
            text=text,
            bg=bg,
            fg=fg,
            activebackground=active_bg,
            activeforeground=fg,
            relief="flat",
            bd=0,
            padx=12,
            pady=7,
            font=("Segoe UI", 9, "bold"),
            cursor="hand2",
            command=command,
        )

    def _build_ui(self) -> None:
        # Top Header Bar
        top = tk.Frame(self.root, bg="#0f172a", padx=16, pady=12)
        top.pack(fill="x")

        lan_ip = get_local_ip()
        info_frame = tk.Frame(top, bg="#0f172a")
        info_frame.pack(side="left")
        tk.Label(info_frame, text="LAN Study Hub", fg="#ffffff", bg="#0f172a", font=("Segoe UI", 12, "bold")).pack(side="left")
        tk.Label(
            info_frame,
            text=f"   IP: {lan_ip}   |   Control: {CONTROL_PORT}   |   FTP Data: {DATA_PORT}",
            fg="#94a3b8",
            bg="#0f172a",
            font=("Segoe UI", 9),
        ).pack(side="left", padx=(6, 0))

        controls_right = tk.Frame(top, bg="#0f172a")
        controls_right.pack(side="right")

        tk.Label(controls_right, text="Room PIN:", fg="#fbbf24", bg="#0f172a", font=("Segoe UI", 9, "bold")).pack(side="left", padx=(0, 6))
        self.pin_entry = tk.Entry(
            controls_right,
            textvariable=self.pin_var,
            width=9,
            font=("Consolas", 11, "bold"),
            justify="center",
            bg="#1e293b",
            fg="#ffffff",
            insertbackground="#ffffff",
            disabledbackground="#1e293b",
            disabledforeground="#fbbf24",
            relief="flat",
            highlightbackground="#475569",
            highlightthickness=1,
        )
        self.pin_entry.pack(side="left", ipady=3, padx=(0, 14))

        self.whitelist_chk = tk.Checkbutton(
            controls_right,
            text="Enforce Roster",
            variable=self.whitelist_var,
            fg="#e2e8f0",
            bg="#0f172a",
            selectcolor="#1e293b",
            activebackground="#0f172a",
            activeforeground="#ffffff",
            font=("Segoe UI", 9),
            cursor="hand2",
            command=self._toggle_whitelist,
        )
        self.whitelist_chk.pack(side="left", padx=(0, 14))

        self.start_btn = self._make_button(controls_right, "Start Server", "#16a34a", "#15803d", self._toggle_server)
        self.start_btn.pack(side="left")

        # Main 3-Column Card Grid (fixed minsize ensures buttons are never clipped)
        body = tk.Frame(self.root, bg="#f1f5f9", padx=14, pady=14)
        body.pack(fill="both", expand=True)
        body.columnconfigure(0, weight=1, minsize=250)
        body.columnconfigure(1, weight=1, minsize=250)
        body.columnconfigure(2, weight=2, minsize=400)
        body.rowconfigure(0, weight=1)

        # Column 1: Online Classmates
        left_card, left = self._make_card(body, "Online Classmates")
        left_card.grid(row=0, column=0, sticky="nsew", padx=(0, 10))
        self.users_list = tk.Listbox(
            left,
            font=("Segoe UI", 10),
            bd=0,
            highlightthickness=0,
            activestyle="none",
            selectbackground="#dbeafe",
            selectforeground="#1e3a8a",
        )
        self.users_list.pack(fill="both", expand=True)

        btn_row = tk.Frame(left, bg="#ffffff")
        btn_row.pack(fill="x", pady=(10, 0))
        btn_row.columnconfigure(0, weight=1)
        btn_row.columnconfigure(1, weight=1)
        self._make_button(btn_row, "Kick & Ban", "#dc2626", "#b91c1c", self._kick_selected).grid(
            row=0, column=0, sticky="ew", padx=(0, 4)
        )
        self._make_button(btn_row, "Unban All", "#475569", "#334155", self._unban_all).grid(
            row=0, column=1, sticky="ew", padx=(4, 0)
        )

        # Column 2: FTP File Vault
        mid_card, mid = self._make_card(body, "FTP Shared Vault", "server_files/")
        mid_card.grid(row=0, column=1, sticky="nsew", padx=(0, 10))
        self.files_list = tk.Listbox(
            mid,
            font=("Segoe UI", 9),
            bd=0,
            highlightthickness=0,
            activestyle="none",
            selectbackground="#dbeafe",
            selectforeground="#1e3a8a",
        )
        self.files_list.pack(fill="both", expand=True)
        self._make_button(mid, "Refresh Files", "#2563eb", "#1d4ed8", self._refresh_files).pack(fill="x", pady=(10, 0))

        # Column 3: Live Network & Security Traffic Log
        right_card, right = self._make_card(body, "Live Network & Security Monitor", "TCP 5000 / 5001")
        right_card.grid(row=0, column=2, sticky="nsew")
        self.log_box = scrolledtext.ScrolledText(
            right,
            width=40,
            state="disabled",
            font=("Consolas", 9),
            bg="#0f172a",
            fg="#e2e8f0",
            bd=0,
            padx=8,
            pady=8,
        )
        self.log_box.pack(fill="both", expand=True)

        # Bottom Status Bar
        bottom = tk.Frame(self.root, bg="#e2e8f0", padx=16, pady=7)
        bottom.pack(fill="x")
        tk.Label(bottom, textvariable=self.status_var, bg="#e2e8f0", fg="#1e293b", font=("Segoe UI", 9, "bold")).pack(side="left")
        tk.Label(bottom, textvariable=self.ban_count_var, bg="#e2e8f0", fg="#dc2626", font=("Segoe UI", 9, "bold")).pack(side="right")

    def _toggle_server(self) -> None:
        if self.server is None:
            pin = self.pin_var.get().strip()
            if not pin:
                messagebox.showwarning("Missing PIN", "Please enter a Room PIN before starting.")
                return
            self.server = StudyHubServer(
                room_pin=pin,
                enforce_whitelist=self.whitelist_var.get(),
                on_event=self._on_server_event,
            )
            try:
                self.server.start()
            except OSError as exc:
                messagebox.showerror("Port Error", f"Could not start server:\n{exc}")
                self.server = None
                return

            self.pin_entry.config(state="disabled")
            self.start_btn.config(text="Stop Server", bg="#dc2626", activebackground="#b91c1c")
            self.status_var.set(f"Running  |  Share IP {get_local_ip()} and Room PIN '{pin}' with your class")
            self._refresh_files()
        else:
            self.server.stop()
            self.server = None
            self.pin_entry.config(state="normal")
            self.start_btn.config(text="Start Server", bg="#16a34a", activebackground="#15803d")
            self.status_var.set("Server stopped — click Start Server to begin")
            self.users_list.delete(0, "end")

    def _toggle_whitelist(self) -> None:
        if self.server:
            self.server.enforce_whitelist = self.whitelist_var.get()
            state = "ON" if self.server.enforce_whitelist else "OFF"
            self.server.log("SECURITY", f"Class whitelist enforcement turned {state}.")

    def _on_server_event(self, event_type: str, data=None) -> None:
        """Schedule thread-safe GUI updates on the main Tkinter thread."""
        self.root.after(0, self._handle_ui_update, event_type, data)

    def _handle_ui_update(self, event_type: str, data) -> None:
        if event_type == "log":
            self.log_box.config(state="normal")
            self.log_box.insert("end", data + "\n")
            self.log_box.see("end")
            self.log_box.config(state="disabled")
        elif event_type == "users" and self.server:
            self.users_list.delete(0, "end")
            with self.server.lock:
                for uid, info in sorted(self.server.clients.items()):
                    self.users_list.insert("end", f"{uid}  ({info['ip']})")
        elif event_type == "files":
            self._refresh_files()
        elif event_type == "bans" and self.server:
            with self.server.lock:
                self.ban_count_var.set(f"Blocked IPs: {len(self.server.blocked_ips)}")

    def _refresh_files(self) -> None:
        self.files_list.delete(0, "end")
        if not os.path.exists(FILES_DIR):
            return
        for name in sorted(os.listdir(FILES_DIR)):
            path = os.path.join(FILES_DIR, name)
            if os.path.isfile(path) and not name.endswith(".part"):
                self.files_list.insert("end", f"{name} ({format_size(os.path.getsize(path))})")

    def _kick_selected(self) -> None:
        if not self.server:
            return
        sel = self.users_list.curselection()
        if not sel:
            return
        entry = self.users_list.get(sel[0])
        student_id = entry.split("  (")[0]
        self.server.kick_student(student_id, ban_ip=True)

    def _unban_all(self) -> None:
        if self.server:
            self.server.clear_bans()

    def _on_close(self) -> None:
        if self.server:
            self.server.stop()
        self.root.destroy()


if __name__ == "__main__":
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        pass
    root = tk.Tk()
    ServerGUI(root)
    root.mainloop()
