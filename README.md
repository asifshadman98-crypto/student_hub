# LAN Study Hub — Computer Networks Final Project

A classroom-only **Multi-User Chat + Mini-FTP File Vault** built in pure Python (`socket`, `threading`, `hashlib`, `tkinter`) with **3-Layer Campus Wi-Fi Access Control**.

---

## 1. How to Run & Demo

### Option A: Demo on 1 Laptop (Easiest for Viva)
1. Start the host server:
   ```bash
   python server.py
   ```
   Click **Start Server** and note the **Room PIN** (e.g., `CN4821`).
2. Open two (or more) student windows in separate terminals:
   ```bash
   python client.py
   ```
   - Window 1: Server IP `127.0.0.1`, Student ID `Asif`, Room PIN `<your PIN>`
   - Window 2: Server IP `127.0.0.1`, Student ID `2023-101`, Room PIN `<your PIN>`
3. Try entering a **wrong PIN 3 times** or a **non-listed ID** (`Outsider`) to show Ma'am how other batches on the same campus Wi-Fi are blocked and auto-banned!

### Option B: Demo Across 2+ Laptops on the Same Wi-Fi
1. Run `python server.py` on Laptop 1 and click **Start Server**.
2. Read the **LAN IP** shown at the top (e.g., `192.168.1.15`).
3. On Laptop 2, run `python client.py`, enter Laptop 1's **LAN IP**, a valid **Student ID** from `allowed_students.txt`, and the **Room PIN**.
   *(If Windows Defender Firewall pops up on Laptop 1, click **Allow access** on Private/Public networks so ports `5000` and `5001` are reachable.)*

---

## 2. Networking Architecture (Whiteboard Diagram for Ma'am)

```text
  Student Client                                  Host Server
  --------------                                  -----------
  Control Socket  ---- TCP Port 5000 (JSON) ----> AUTH | CHAT | DM | LIST | REQ_UPLOAD/DOWNLOAD
  Data Socket     ---- TCP Port 5001 (Bytes) ---> Authorized 4096-byte binary FTP file stream
```

### Key CN Concepts Used
1. **TCP (`SOCK_STREAM`)**: Reliable, ordered delivery for chat and binary files.
2. **Dual-Channel FTP Design**:
   - **Port `5000` (Control):** Handles login (`AUTH`), chat (`CHAT`/`DM`), and file requests.
   - **Port `5001` (Data):** Streams raw file bytes in `4096`-byte chunks only after a one-time transfer `token` is issued on Port `5000`.
3. **Application-Layer Framing**: TCP is a raw byte stream, so `protocol.py` ends every JSON message with `\n` (`recv_json` reads until `\n`).
4. **Campus Wi-Fi Access Control (Why IP/MAC filtering isn't enough)**:
   - Campus Wi-Fi uses shared **DHCP**, so other batches get IPs in the same subnet, and devices randomize **MAC** addresses.
   - Instead, we verify **Room PIN + Class Roster (`allowed_students.txt`) + Duplicate ID Check + 3-Strike IP Auto-Ban** right at the Application Layer.
5. **Data Integrity (`SHA-256`)**: Every upload and download is verified byte-for-byte against its SHA-256 checksum.

---

## 3. Function-by-Function Viva Cheat Sheet

### `protocol.py`
| Function | What It Does |
|---|---|
| `get_local_ip()` | Finds the laptop's Wi-Fi IPv4 address using a non-sending UDP socket lookup. |
| `send_json(sock, payload)` | Converts a Python dictionary to a JSON string + `\n` and calls `sendall()`. |
| `recv_json(sock, rx_buffer)` | Reads `4096`-byte chunks until `\n` to reconstruct one complete JSON message from the TCP stream. |
| `compute_sha256(filepath)` | Reads a file in `4096`-byte chunks and calculates its SHA-256 integrity hash. |

### `server.py` (`StudyHubServer`)
| Function | What It Does |
|---|---|
| `start()` | Binds Control (`5000`) and Data (`5001`) TCP sockets and launches accept threads. |
| `accept_control_loop()` | Accepts incoming students on Port `5000` and drops banned IPs immediately. |
| `authenticate_client()` | Checks Room PIN, `allowed_students.txt` whitelist, and duplicate logins (with a 5s timeout). |
| `_record_auth_failure()` | Counts wrong PIN/ID attempts per IP and auto-bans the IP after 3 failures. |
| `handle_client()` | Per-client thread receiving `CHAT`, `DM`, `LIST`, `REQ_UPLOAD`, and `REQ_DOWNLOAD`. |
| `broadcast()` | Forwards group messages and updates (`USER_LIST`, `FILE_LIST`) to connected students. |
| `handle_data_client()` | Validates the one-time FTP token on Port `5001` and streams file bytes (`_receive_file_stream` / `_send_file_stream`). |
| `kick_student()` | Closes a student's socket and adds their IP to `blocked_ips`. |

### `client.py` (`StudyHubClient`)
| Function | What It Does |
|---|---|
| `connect()` | Connects to Port `5000`, sends `AUTH` with Student ID & Room PIN, and checks `AUTH_OK`. |
| `receive_loop()` | Background thread continuously reading server messages so chat updates while typing. |
| `send_chat()` | Sends a `CHAT` (Everyone) or `DM` (one classmate) JSON packet. |
| `upload_file()` | Sends file size + SHA-256 on Port `5000`, then streams raw chunks over Port `5001`. |
| `download_file()` | Receives file chunks over Port `5001` and verifies the downloaded SHA-256 hash. |
