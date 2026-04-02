#!/usr/bin/env python3
"""
Post-quantum encrypted two-user chat over TCP sockets.

- Uses QuantCrypt MLKEM_1024 for NIST-aligned post-quantum KEM.
- Uses QuantCrypt KKDF to derive a deterministic shared AES key.
- Uses AES-256-GCM (PyCryptodome) for point-to-point encryption.

Usage:

  # Terminal 1: server
  python pqchat.py --mode server --host 0.0.0.0 --port 5000

  # Terminal 2: client
  python pqchat.py --mode client --host <server-ip-or-host> --port 5000

Type /quit to close from either side.
"""

import argparse
import socket
import struct
import sys
import threading
import os

from quantcrypt.kem import MLKEM_1024
from quantcrypt.kdf import KKDF
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

STOP_COMMAND = "/quit"

# AES-GCM parameters
NONCE_LEN = 12   # Recommended GCM nonce size
TAG_LEN = 16     # Default GCM tag size


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def os_exit(code=0):
    """Exit the entire program safely from any thread."""
    os._exit(code)


def recv_exact(conn: socket.socket, n: int) -> bytes:
    """
    Receive exactly n bytes from the socket, or raise ConnectionError
    if the connection closes prematurely.
    """
    buf = bytearray()
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Connection closed while receiving data.")
        buf.extend(chunk)
    return bytes(buf)


# ---------------------------------------------------------------------------
# PQ handshake: MLKEM_1024 + KKDF -> 32-byte AES key
# ---------------------------------------------------------------------------

def perform_handshake_server(conn: socket.socket) -> bytes:
    """
    Server side:
      1. Generate MLKEM_1024 keypair.
      2. Send public key to client.
      3. Receive KEM ciphertext from client.
      4. Decapsulate shared secret.
      5. Derive a 32-byte AES key via KKDF (deterministic).

    Returns:
      32-byte AES key.
    """
    kem = MLKEM_1024()

    # Generate KEM keypair
    public_key, secret_key = kem.keygen()

    # Send public key (length-prefixed)
    pk_len = len(public_key)
    conn.sendall(struct.pack("!I", pk_len) + public_key)

    # Receive ciphertext (length-prefixed)
    ct_len_bytes = recv_exact(conn, 4)
    (ct_len,) = struct.unpack("!I", ct_len_bytes)
    cipher_text = recv_exact(conn, ct_len)

    # Decapsulate shared secret
    shared_secret = kem.decaps(secret_key, cipher_text)

    # Deterministic KDF: KKDF(master=shared_secret, key_len=32, num_keys=1)
    # returns a tuple of keys; we just take the first.
    (aes_key,) = KKDF(master=shared_secret, key_len=32, num_keys=1)
    return aes_key


def perform_handshake_client(conn: socket.socket) -> bytes:
    """
    Client side:
      1. Receive MLKEM_1024 public key from server.
      2. Encapsulate shared secret and produce ciphertext.
      3. Send ciphertext to server.
      4. Derive a 32-byte AES key via KKDF (deterministic).

    Returns:
      32-byte AES key.
    """
    # Receive public key
    pk_len_bytes = recv_exact(conn, 4)
    (pk_len,) = struct.unpack("!I", pk_len_bytes)
    public_key = recv_exact(conn, pk_len)

    kem = MLKEM_1024()

    # Encapsulate shared secret
    cipher_text, shared_secret = kem.encaps(public_key)

    # Send ciphertext (length-prefixed)
    ct_len = len(cipher_text)
    conn.sendall(struct.pack("!I", ct_len) + cipher_text)

    # Same deterministic KDF as on server
    (aes_key,) = KKDF(master=shared_secret, key_len=32, num_keys=1)
    return aes_key


# ---------------------------------------------------------------------------
# Framed AES-GCM messaging
# ---------------------------------------------------------------------------

def send_encrypted_message(conn: socket.socket, key: bytes, plaintext: bytes):
    """
    Encrypt a message using AES-256-GCM and send it with length prefix.

    Frame:
      [4 bytes packet_len][packet]
    where packet = nonce (12) || tag (16) || ciphertext
    """
    nonce = get_random_bytes(NONCE_LEN)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)

    packet = nonce + tag + ciphertext
    header = struct.pack("!I", len(packet))
    conn.sendall(header + packet)


def recv_encrypted_message(conn: socket.socket, key: bytes) -> bytes:
    """
    Receive and decrypt a single AES-GCM framed message.
    """
    header = recv_exact(conn, 4)
    (packet_len,) = struct.unpack("!I", header)
    packet = recv_exact(conn, packet_len)

    if len(packet) < NONCE_LEN + TAG_LEN:
        raise ConnectionError("Received malformed packet.")

    nonce = packet[:NONCE_LEN]
    tag = packet[NONCE_LEN:NONCE_LEN + TAG_LEN]
    ciphertext = packet[NONCE_LEN + TAG_LEN:]

    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    plaintext = cipher.decrypt_and_verify(ciphertext, tag)
    return plaintext


# ---------------------------------------------------------------------------
# UI loops
# ---------------------------------------------------------------------------

def recv_loop(conn: socket.socket, key: bytes, peer_name="Peer"):
    """
    Receive loop: decrypt incoming messages and print them.
    """
    try:
        while True:
            try:
                plaintext = recv_encrypted_message(conn, key)
            except ConnectionError:
                print(f"\n[{peer_name}] disconnected.")
                break
            except (ValueError, KeyError):
                # Decryption / auth failure
                print(f"\n[{peer_name}] sent an invalid or tampered message; closing.")
                break

            msg = plaintext.decode("utf-8", errors="replace")
            if msg.endswith("\n"):
                msg = msg[:-1]

            print(f"\n[{peer_name}]: {msg}")
    except (OSError, KeyboardInterrupt):
        print(f"\nConnection to {peer_name} lost.")
    finally:
        try:
            conn.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        conn.close()
        os_exit()


def send_loop(conn: socket.socket, key: bytes):
    """
    Send loop: read lines from stdin, encrypt, and send.
    Typing /quit closes the connection.
    """
    try:
        while True:
            try:
                line = input()
            except EOFError:
                line = STOP_COMMAND

            if line.strip() == STOP_COMMAND:
                print("Closing connection...")
                break

            plaintext = (line + "\n").encode("utf-8")

            try:
                send_encrypted_message(conn, key, plaintext)
            except (BrokenPipeError, ConnectionError, OSError):
                print("Unable to send (connection closed).")
                break
    finally:
        try:
            conn.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        conn.close()
        os_exit()


# ---------------------------------------------------------------------------
# Server / client wrappers
# ---------------------------------------------------------------------------

def run_server(host: str, port: int):
    """
    Run in server mode: bind, accept one client, perform PQ handshake,
    then start encrypted chat.
    """
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((host, port))
        s.listen(1)

        print(f"Server listening on {host}:{port}")
        print("Waiting for incoming connection...")

        conn, addr = s.accept()
        peer = f"{addr[0]}:{addr[1]}"
        print(f"Connection from {peer}")

        # Post-quantum handshake
        print("Performing post-quantum key exchange (ML-KEM-1024)...")
        key = perform_handshake_server(conn)
        print("Secure PQC channel established.\n")

        # Start receiver thread
        recv_thread = threading.Thread(
            target=recv_loop, args=(conn, key, peer), daemon=True
        )
        recv_thread.start()

        print(f"Type messages and press Enter to send. Type {STOP_COMMAND} to quit.")
        send_loop(conn, key)


def run_client(host: str, port: int):
    """
    Run in client mode: connect to server, perform PQ handshake,
    then start encrypted chat.
    """
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        try:
            print(f"Connecting to {host}:{port} ...")
            s.connect((host, port))
        except OSError as e:
            print(f"Failed to connect: {e}")
            sys.exit(1)

        print(f"Connected to {host}:{port}")

        # Post-quantum handshake
        print("Performing post-quantum key exchange (ML-KEM-1024)...")
        key = perform_handshake_client(s)
        print("Secure PQC channel established.\n")

        # Start receiver thread
        recv_thread = threading.Thread(
            target=recv_loop, args=(s, key, f"{host}:{port}"), daemon=True
        )
        recv_thread.start()

        print(f"Type messages and press Enter to send. Type {STOP_COMMAND} to quit.")
        send_loop(s, key)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def parse_args():
    parser = argparse.ArgumentParser(
        description="Post-quantum encrypted two-user command-line chat."
    )
    parser.add_argument(
        "--mode",
        choices=["server", "client"],
        required=True,
        help="Run in 'server' or 'client' mode.",
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Hostname or IP to bind/connect (default: 127.0.0.1).",
    )
    parser.add_argument(
        "--port",
        type=int,
        required=True,
        help="Port number to bind/listen or connect to.",
    )
    return parser.parse_args()


def main():
    args = parse_args()
    try:
        if args.mode == "server":
            run_server(args.host, args.port)
        else:
            run_client(args.host, args.port)
    except KeyboardInterrupt:
        print("\nInterrupted by user, exiting.")
        sys.exit(0)


if __name__ == "__main__":
    main()
