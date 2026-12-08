"""
client.py - Student Client for LAN Study Hub (Chat + Mini-FTP + SHA-256 Integrity Check).

Run this on any student's laptop (or open multiple windows on 127.0.0.1 to demo):
    python client.py

Main Functions / Responsibilities:
- StudyHubClient.connect()        : Connects to Control Port (5000) and sends AUTH handshake.
- StudyHubClient.receive_loop()   : Background thread reading incoming chat/FTP responses.
- StudyHubClient.send_chat()      : Sends group chat or private DM over Control Port (5000).
- StudyHubClient.upload_file()    : Requests FTP token, then streams file chunks over Data Port (5001).
- StudyHubClient.download_file()  : Downloads file over Port (5001) and verifies SHA-256 checksum.
- ClientGUI                       : Tkinter interface for classmates.
"""

import ctypes
import os
import queue
import socket
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext, ttk

from protocol import (
    BUFFER_SIZE,
    CONTROL_PORT,
    compute_sha256,
    format_size,
    recv_json,
    send_json,
)


class StudyHubClient:
    """TCP client managing the Control socket (chat/commands) and Data transfers (FTP)."""

    def __init__(self, on_message=None):
        self.on_message = on_message
        self.sock: socket.socket | None = None
        self.connected = False
        self.server_ip = "127.0.0.1"
        self.student_id = ""

        # Queues used to coordinate Control-Channel FTP tokens with Data-Channel transfers
        self._upload_ready_q: queue.Queue = queue.Queue()
        self._download_ready_q: queue.Queue = queue.Queue()

    def _emit(self, event_type: str, payload=None) -> None:
        if self.on_message:
            self.on_message(event_type, payload)

    # ------------------------------------------------------------------
    # Connection & Authentication Handshake
    # ------------------------------------------------------------------
    def connect(self, server_ip: str, student_id: str, pin: str, control_port: int = CONTROL_PORT) -> tuple[bool, str, dict]:
        """
        Open TCP connection to Control Port, send AUTH packet, and wait for AUTH_OK/AUTH_FAIL.
        Returns (success, status_message, auth_payload).
        """
        self.server_ip = server_ip.strip()
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(6.0)

        try:
            sock.connect((self.server_ip, control_port))
            send_json(sock, {"type": "AUTH", "student_id": student_id.strip(), "pin": pin.strip()})

            rx_buffer = bytearray()
            reply = recv_json(sock, rx_buffer)
            if not reply:
                sock.close()
                return False, "Server closed the connection (your IP may be blocked).", {}

            if reply.get("type") != "AUTH_OK":
                sock.close()
                return False, reply.get("reason", "Authentication rejected."), {}

            sock.settimeout(None)
            self.sock = sock
            self.student_id = reply["student_id"]
            self.connected = True

            threading.Thread(target=self.receive_loop, args=(rx_buffer,), daemon=True).start()
            return True, f"Connected as {self.student_id}", reply

        except OSError as exc:
            sock.close()
            return False, f"Could not reach server: {exc}", {}

    def disconnect(self) -> None:
        """Close the client's TCP Control socket."""
        self.connected = False
        if self.sock:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None

    # ------------------------------------------------------------------
    # Background Listener (Control Port 5000)
    # ------------------------------------------------------------------
    def receive_loop(self, rx_buffer: bytearray) -> None:
        """Continuously listen for incoming JSON packets from the server."""
        try:
            while self.connected and self.sock:
                packet = recv_json(self.sock, rx_buffer)
                if packet is None:
                    break

                ptype = packet.get("type")
                if ptype == "UPLOAD_READY":
                    self._upload_ready_q.put(packet)
                elif ptype == "DOWNLOAD_READY":
                    self._download_ready_q.put(packet)
                else:
                    self._emit("packet", packet)
        except (OSError, ValueError):
            pass
        finally:
            was_connected = self.connected
            self.disconnect()
            if was_connected:
                self._emit("disconnected", "Disconnected from server.")

    # ------------------------------------------------------------------
    # Chat & FTP Control Commands
    # ------------------------------------------------------------------
    def send_chat(self, text: str, target: str = "Everyone") -> None:
        """Send a public group message or a private DM."""
        if not self.connected or not self.sock:
            return
        if target == "Everyone":
            send_json(self.sock, {"type": "CHAT", "text": text})
        else:
            send_json(self.sock, {"type": "DM", "target": target, "text": text})

    def request_file_list(self) -> None:
        if self.connected and self.sock:
            send_json(self.sock, {"type": "LIST"})

    # ------------------------------------------------------------------
    # FTP Data Channel Transfers (Port 5001)
    # ------------------------------------------------------------------
    def upload_file(self, filepath: str) -> tuple[bool, str]:
        """
        1. Compute file size and SHA-256 on client.
        2. Ask server on Control Port (5000) for an upload token.
        3. Open Data Port (5001), send token, and stream raw bytes in 4096-byte chunks.
        """
        if not self.connected or not self.sock:
            return False, "Not connected."

        filename = os.path.basename(filepath)
        filesize = os.path.getsize(filepath)
        sha256 = compute_sha256(filepath)

        # Clear any stale queued responses before issuing request
        while not self._upload_ready_q.empty():
            self._upload_ready_q.get_nowait()

        send_json(self.sock, {
            "type": "REQ_UPLOAD",
            "filename": filename,
            "size": filesize,
            "sha256": sha256,
        })

        try:
            ready = self._upload_ready_q.get(timeout=8.0)
        except queue.Empty:
            return False, "Server did not approve upload in time."

        data_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            data_sock.connect((self.server_ip, int(ready["data_port"])))
            send_json(data_sock, {"token": ready["token"]})
            with open(filepath, "rb") as f:
                while True:
                    chunk = f.read(BUFFER_SIZE)
                    if not chunk:
                        break
                    data_sock.sendall(chunk)
            return True, f"Uploaded '{filename}' ({format_size(filesize)})"
        except OSError as exc:
            return False, f"Upload failed: {exc}"
        finally:
            data_sock.close()

    def download_file(self, filename: str, save_path: str) -> tuple[bool, str]:
        """
        1. Ask server on Control Port (5000) for file metadata + download token.
        2. Open Data Port (5001), send token, and receive exact byte count.
        3. Verify downloaded file's SHA-256 matches the server's checksum.
        """
        if not self.connected or not self.sock:
            return False, "Not connected."

        while not self._download_ready_q.empty():
            self._download_ready_q.get_nowait()

        send_json(self.sock, {"type": "REQ_DOWNLOAD", "filename": filename})

        try:
            ready = self._download_ready_q.get(timeout=8.0)
        except queue.Empty:
            return False, "File unavailable or request timed out."

        expected_size = int(ready["size"])
        expected_sha = ready["sha256"]

        data_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            data_sock.connect((self.server_ip, int(ready["data_port"])))
            send_json(data_sock, {"token": ready["token"]})

            received = 0
            with open(save_path, "wb") as f:
                while received < expected_size:
                    chunk = data_sock.recv(min(BUFFER_SIZE, expected_size - received))
                    if not chunk:
                        break
                    f.write(chunk)
                    received += len(chunk)

            if received != expected_size:
                return False, f"Download incomplete ({received}/{expected_size} bytes)."

            actual_sha = compute_sha256(save_path)
            if actual_sha != expected_sha:
                return False, "Integrity check FAILED (SHA-256 mismatch)!"

            return True, f"Downloaded '{filename}' — SHA-256 Verified"
        except OSError as exc:
            return False, f"Download failed: {exc}"
        finally:
            data_sock.close()


# ======================================================================
# Tkinter Student Interface (Modern Flat Layout)
# ======================================================================
class ClientGUI:
    """Student desktop UI with Login Bar, Group/DM Chat, and Mini-FTP File Vault."""

    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("LAN Study Hub — Student Client")
        self.root.geometry("1040x620")
        self.root.minsize(900, 520)
        self.root.configure(bg="#f1f5f9")

        self.client = StudyHubClient(on_message=self._on_client_event)
        self.files_cache: list[dict] = []

        self.ip_var = tk.StringVar(value="127.0.0.1")
        self.id_var = tk.StringVar(value="2023-101")
        self.pin_var = tk.StringVar()
        self.target_var = tk.StringVar(value="Everyone")
        self.ftp_status_var = tk.StringVar(value="FTP Status: Disconnected")

        self._build_ui()
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

    def _make_card(self, parent: tk.Widget, title: str, subtitle: str = "") -> tuple[tk.Frame, tk.Frame]:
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

    def _make_button(
        self, parent: tk.Widget, text: str, bg: str, active_bg: str, command, state: str = "normal", fg: str = "#ffffff"
    ) -> tk.Button:
        """Create a flat modern button with comfortable padding."""
        return tk.Button(
            parent,
            text=text,
            bg=bg,
            fg=fg,
            activebackground=active_bg,
            activeforeground=fg,
            disabledforeground="#cbd5e1",
            relief="flat",
            bd=0,
            padx=12,
            pady=7,
            font=("Segoe UI", 9, "bold"),
            cursor="hand2",
            state=state,
            command=command,
        )

    def _make_dark_entry(self, parent: tk.Widget, var: tk.StringVar, width: int) -> tk.Entry:
        return tk.Entry(
            parent,
            textvariable=var,
            width=width,
            font=("Segoe UI", 10),
            bg="#1e293b",
            fg="#ffffff",
            insertbackground="#ffffff",
            disabledbackground="#1e293b",
            disabledforeground="#94a3b8",
            relief="flat",
            highlightbackground="#475569",
            highlightthickness=1,
        )

    def _build_ui(self) -> None:
        # Top Auth / Connection Bar
        top = tk.Frame(self.root, bg="#0f172a", padx=16, pady=12)
        top.pack(fill="x")

        tk.Label(top, text="LAN Study Hub", fg="#ffffff", bg="#0f172a", font=("Segoe UI", 12, "bold")).pack(
            side="left", padx=(0, 18)
        )

        tk.Label(top, text="Server IP:", fg="#cbd5e1", bg="#0f172a", font=("Segoe UI", 9, "bold")).pack(side="left")
        self.ip_entry = self._make_dark_entry(top, self.ip_var, 15)
        self.ip_entry.pack(side="left", ipady=3, padx=(6, 14))

        tk.Label(top, text="Student ID:", fg="#cbd5e1", bg="#0f172a", font=("Segoe UI", 9, "bold")).pack(side="left")
        self.id_entry = self._make_dark_entry(top, self.id_var, 13)
        self.id_entry.pack(side="left", ipady=3, padx=(6, 14))

        tk.Label(top, text="Room PIN:", fg="#fbbf24", bg="#0f172a", font=("Segoe UI", 9, "bold")).pack(side="left")
        self.pin_entry = self._make_dark_entry(top, self.pin_var, 10)
        self.pin_entry.pack(side="left", ipady=3, padx=(6, 14))

        self.connect_btn = self._make_button(top, "Join Class", "#2563eb", "#1d4ed8", self._toggle_connect)
        self.connect_btn.pack(side="right")

        # Main 2-Panel Card Layout
        body = tk.Frame(self.root, bg="#f1f5f9", padx=14, pady=14)
        body.pack(fill="both", expand=True)
        body.columnconfigure(0, weight=3, minsize=460)
        body.columnconfigure(1, weight=2, minsize=340)
        body.rowconfigure(0, weight=1)

        # Left Panel: Classroom Chat
        chat_card, chat_frame = self._make_card(body, "Classroom Chat", "TCP Port 5000")
        chat_card.grid(row=0, column=0, sticky="nsew", padx=(0, 10))

        self.chat_box = scrolledtext.ScrolledText(
            chat_frame,
            width=40,
            state="disabled",
            wrap="word",
            font=("Segoe UI", 10),
            bg="#ffffff",
            fg="#0f172a",
            bd=0,
            padx=4,
            pady=4,
        )
        self.chat_box.pack(fill="both", expand=True)
        self.chat_box.tag_config("sys", foreground="#64748b", font=("Segoe UI", 9, "italic"))
        self.chat_box.tag_config("dm", foreground="#7c3aed", font=("Segoe UI", 10, "bold"))
        self.chat_box.tag_config("err", foreground="#dc2626", font=("Segoe UI", 9, "bold"))

        send_row = tk.Frame(chat_frame, bg="#ffffff")
        send_row.pack(fill="x", pady=(10, 0))

        self.target_menu = ttk.Combobox(send_row, textvariable=self.target_var, values=["Everyone"], state="readonly", width=13)
        self.target_menu.pack(side="left", padx=(0, 8))

        self.msg_entry = tk.Entry(
            send_row,
            font=("Segoe UI", 10),
            bg="#f8fafc",
            fg="#0f172a",
            relief="flat",
            highlightbackground="#cbd5e1",
            highlightthickness=1,
            highlightcolor="#2563eb",
        )
        self.msg_entry.pack(side="left", fill="x", expand=True, ipady=5, padx=(0, 8))
        self.msg_entry.bind("<Return>", lambda _e: self._send_chat())

        self.send_btn = self._make_button(send_row, "Send", "#16a34a", "#15803d", self._send_chat, state="disabled")
        self.send_btn.pack(side="right")

        # Right Panel: Mini-FTP File Vault
        ftp_card, ftp_frame = self._make_card(body, "Mini-FTP File Vault", "TCP Port 5001")
        ftp_card.grid(row=0, column=1, sticky="nsew")

        self.files_list = tk.Listbox(
            ftp_frame,
            font=("Segoe UI", 9),
            bd=0,
            highlightthickness=0,
            activestyle="none",
            selectbackground="#dbeafe",
            selectforeground="#1e3a8a",
        )
        self.files_list.pack(fill="both", expand=True)

        ftp_btns = tk.Frame(ftp_frame, bg="#ffffff")
        ftp_btns.pack(fill="x", pady=(10, 6))
        ftp_btns.columnconfigure(0, weight=1)
        ftp_btns.columnconfigure(1, weight=1)
        ftp_btns.columnconfigure(2, weight=1)

        self.upload_btn = self._make_button(
            ftp_btns, "Upload File", "#2563eb", "#1d4ed8", self._upload_file, state="disabled"
        )
        self.upload_btn.grid(row=0, column=0, sticky="ew", padx=(0, 4))

        self.download_btn = self._make_button(
            ftp_btns, "Download", "#0d9488", "#0f766e", self._download_file, state="disabled"
        )
        self.download_btn.grid(row=0, column=1, sticky="ew", padx=4)

        self.refresh_btn = self._make_button(
            ftp_btns, "Refresh", "#475569", "#334155", self.client.request_file_list, state="disabled"
        )
        self.refresh_btn.grid(row=0, column=2, sticky="ew", padx=(4, 0))

        tk.Label(
            ftp_frame, textvariable=self.ftp_status_var, bg="#f8fafc", fg="#334155", font=("Segoe UI", 8, "bold"), anchor="w", padx=8, pady=5
        ).pack(fill="x")

    # ------------------------------------------------------------------
    # Actions
    # ------------------------------------------------------------------
    def _toggle_connect(self) -> None:
        if not self.client.connected:
            ok, msg, payload = self.client.connect(self.ip_var.get(), self.id_var.get(), self.pin_var.get())
            if not ok:
                messagebox.showerror("Access Denied", msg)
                return

            self.root.title(f"LAN Study Hub — {self.client.student_id}")
            self._set_controls(True)
            self._append_chat(f"Connected to {self.ip_var.get()} as {self.client.student_id}.", "sys")
            self._update_users(payload.get("users", []))
            self._update_files(payload.get("files", []))
            self.ftp_status_var.set("FTP Status: Ready (Dual-Channel TCP)")
        else:
            self.client.disconnect()
            self._set_controls(False)
            self._append_chat("Disconnected from study hub.", "sys")
            self.ftp_status_var.set("FTP Status: Disconnected")

    def _set_controls(self, active: bool) -> None:
        entry_state = "disabled" if active else "normal"
        btn_state = "normal" if active else "disabled"
        for widget in (self.ip_entry, self.id_entry, self.pin_entry):
            widget.config(state=entry_state)
        for btn in (self.send_btn, self.upload_btn, self.download_btn, self.refresh_btn):
            btn.config(state=btn_state)
        self.connect_btn.config(
            text="Leave" if active else "Join Class",
            bg="#dc2626" if active else "#2563eb",
            activebackground="#b91c1c" if active else "#1d4ed8",
        )

    def _send_chat(self) -> None:
        text = self.msg_entry.get().strip()
        if not text or not self.client.connected:
            return
        self.client.send_chat(text, self.target_var.get())
        self.msg_entry.delete(0, "end")

    def _upload_file(self) -> None:
        path = filedialog.askopenfilename(title="Select file to share with your class")
        if not path:
            return
        self.ftp_status_var.set("FTP Status: Uploading over Port 5001...")

        def worker():
            ok, msg = self.client.upload_file(path)
            self.root.after(0, self._finish_ftp, ok, msg)

        threading.Thread(target=worker, daemon=True).start()

    def _download_file(self) -> None:
        sel = self.files_list.curselection()
        if not sel:
            messagebox.showinfo("Select File", "Choose a file from the vault list first.")
            return
        file_meta = self.files_cache[sel[0]]
        save_path = filedialog.asksaveasfilename(initialfile=file_meta["name"], title="Save downloaded file")
        if not save_path:
            return
        self.ftp_status_var.set("FTP Status: Downloading over Port 5001...")

        def worker():
            ok, msg = self.client.download_file(file_meta["name"], save_path)
            self.root.after(0, self._finish_ftp, ok, msg)

        threading.Thread(target=worker, daemon=True).start()

    def _finish_ftp(self, ok: bool, msg: str) -> None:
        self.ftp_status_var.set(f"FTP Status: {msg}")
        self._append_chat(msg, "sys" if ok else "err")
        if not ok:
            messagebox.showerror("FTP Transfer Error", msg)

    # ------------------------------------------------------------------
    # Incoming Events from Server
    # ------------------------------------------------------------------
    def _on_client_event(self, event_type: str, payload) -> None:
        self.root.after(0, self._handle_ui_event, event_type, payload)

    def _handle_ui_event(self, event_type: str, payload) -> None:
        if event_type == "disconnected":
            self._set_controls(False)
            self._append_chat(str(payload), "err")
            self.ftp_status_var.set("FTP Status: Disconnected")
            return

        ptype = payload.get("type")
        if ptype == "CHAT":
            self._append_chat(f"{payload['sender']}: {payload['text']}")
        elif ptype == "DM":
            self._append_chat(f"[DM {payload['sender']} -> {payload['target']}]: {payload['text']}", "dm")
        elif ptype == "SYS":
            self._append_chat(payload["text"], "sys")
        elif ptype == "ERROR":
            self._append_chat(f"Alert: {payload['text']}", "err")
        elif ptype == "USER_LIST":
            self._update_users(payload.get("users", []))
        elif ptype == "FILE_LIST":
            self._update_files(payload.get("files", []))

    def _append_chat(self, line: str, tag: str | None = None) -> None:
        self.chat_box.config(state="normal")
        if tag:
            self.chat_box.insert("end", line + "\n", tag)
        else:
            self.chat_box.insert("end", line + "\n")
        self.chat_box.see("end")
        self.chat_box.config(state="disabled")

    def _update_users(self, users: list[str]) -> None:
        options = ["Everyone"] + [u for u in users if u != self.client.student_id]
        self.target_menu["values"] = options
        if self.target_var.get() not in options:
            self.target_var.set("Everyone")

    def _update_files(self, files: list[dict]) -> None:
        self.files_cache = files
        self.files_list.delete(0, "end")
        for item in files:
            short_hash = item["sha256"][:8]
            self.files_list.insert("end", f"{item['name']} ({format_size(item['size'])}) [{short_hash}]")

    def _on_close(self) -> None:
        self.client.disconnect()
        self.root.destroy()


if __name__ == "__main__":
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        pass
    root = tk.Tk()
    ClientGUI(root)
    root.mainloop()
