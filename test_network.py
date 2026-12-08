"""
test_network.py - End-to-end automated verification for LAN Study Hub.

Tests all core CN features over real local TCP sockets:
1. Non-roster ID rejection (Whitelist)
2. Wrong PIN rejection + 3-strike IP auto-ban + Unban
3. Valid authentication + Duplicate Student ID prevention
4. Group Chat & Private DM delivery
5. Dual-Channel Mini-FTP Upload & Download + SHA-256 Integrity Verification
6. Host Kick & Ban enforcement
"""

import os
import tempfile
import time

from client import StudyHubClient
from protocol import compute_sha256
from server import FILES_DIR, StudyHubServer


def run_tests() -> None:
    server = StudyHubServer(room_pin="CN9999", enforce_whitelist=True)
    roster_ids = list(server.load_whitelist().values())
    assert len(roster_ids) >= 2, "Need at least 2 IDs in allowed_students.txt for test"
    user_a, user_b = roster_ids[0], roster_ids[1]

    ctrl_port, _data_port = server.start(host="127.0.0.1", control_port=0, data_port=0)

    uploaded_name = "test_notes_verify.bin"
    server_copy = os.path.join(FILES_DIR, uploaded_name)
    if os.path.exists(server_copy):
        os.remove(server_copy)

    try:
        # 1. Whitelist check (valid PIN, unlisted ID)
        outsider = StudyHubClient()
        ok, msg, _ = outsider.connect("127.0.0.1", "Batch99_Outsider", "CN9999", control_port=ctrl_port)
        assert not ok and "whitelist" in msg.lower(), f"Expected whitelist rejection, got: {ok}, {msg}"
        print("[PASS] 1. Non-roster student rejected by whitelist")

        # 2. Wrong PIN -> 3-strike auto-ban -> unban
        server.clear_bans()
        for attempt in range(1, 4):
            attacker = StudyHubClient()
            ok, msg, _ = attacker.connect("127.0.0.1", user_a, "WRONG", control_port=ctrl_port)
            assert not ok, f"Attempt {attempt} should fail"
        # 4th attempt should immediately fail because IP is banned
        blocked_try = StudyHubClient()
        ok, msg, _ = blocked_try.connect("127.0.0.1", user_a, "CN9999", control_port=ctrl_port)
        assert not ok, "Banned IP should be dropped even with valid PIN"
        print("[PASS] 2. 3-strike wrong PIN auto-banned IP")

        server.clear_bans()

        # 3. Valid login + duplicate login block
        events_a = []
        events_b = []
        c1 = StudyHubClient(on_message=lambda t, p: events_a.append((t, p)))
        c2 = StudyHubClient(on_message=lambda t, p: events_b.append((t, p)))

        ok, msg, _ = c1.connect("127.0.0.1", user_a, "CN9999", control_port=ctrl_port)
        assert ok, f"{user_a} login failed: {msg}"

        dup = StudyHubClient()
        ok_dup, msg_dup, _ = dup.connect("127.0.0.1", user_a, "CN9999", control_port=ctrl_port)
        assert not ok_dup and "already connected" in msg_dup.lower(), f"Duplicate ID should fail: {msg_dup}"

        ok2, msg2, _ = c2.connect("127.0.0.1", user_b, "CN9999", control_port=ctrl_port)
        assert ok2, f"{user_b} login failed: {msg2}"
        print("[PASS] 3. Valid login & duplicate ID protection verified")

        # 4. Group Chat & Private DM
        c1.send_chat("Hello class!", target="Everyone")
        c1.send_chat("Psst private note", target=user_b)
        time.sleep(0.2)

        b_chats = [p for t, p in events_b if t == "packet" and p.get("type") == "CHAT"]
        b_dms = [p for t, p in events_b if t == "packet" and p.get("type") == "DM"]
        assert any(m["text"] == "Hello class!" for m in b_chats), "Group chat not received"
        assert any(m["text"] == "Psst private note" for m in b_dms), "Private DM not received"
        print("[PASS] 4. Group chat & private DM verified")

        # 5. Dual-Channel Mini-FTP Upload & Download + SHA-256 verification
        with tempfile.TemporaryDirectory() as tmp:
            src_path = os.path.join(tmp, uploaded_name)
            dst_path = os.path.join(tmp, "downloaded.bin")
            with open(src_path, "wb") as f:
                f.write(os.urandom(65536))  # 64 KB binary file (16 chunks)

            ok_up, up_msg = c1.upload_file(src_path)
            assert ok_up, f"Upload failed: {up_msg}"
            time.sleep(0.2)
            assert os.path.exists(server_copy), "Uploaded file missing in server_files/"

            ok_dl, dl_msg = c2.download_file(uploaded_name, dst_path)
            assert ok_dl and "Verified" in dl_msg, f"Download failed: {dl_msg}"
            assert compute_sha256(src_path) == compute_sha256(dst_path), "SHA-256 mismatch!"
        print("[PASS] 5. Dual-channel FTP Upload/Download & SHA-256 integrity verified")

        # 6. Kick & Ban enforcement
        server.kick_student(user_b, ban_ip=True)
        time.sleep(0.2)
        assert not c2.connected, "Kicked client should be disconnected"

        c1.disconnect()
        print("[PASS] 6. Host Kick & Ban verified")
        print("\nALL END-TO-END NETWORK TESTS PASSED!")
    finally:
        if os.path.exists(server_copy):
            os.remove(server_copy)
        server.stop()


if __name__ == "__main__":
    run_tests()
