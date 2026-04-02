# Post-Quantum Encrypted Chat (Python)

A minimal two-party command-line chat application demonstrating
**post-quantum key exchange (ML-KEM-1024)** and **AES-256-GCM encrypted
messaging** over TCP sockets.

------------------------------------------------------------------------

## Overview

This project is a lightweight proof-of-concept showing how to:

-   Establish a shared secret using a **post-quantum Key Encapsulation
    Mechanism (KEM)**
-   Derive a symmetric encryption key deterministically
-   Use that key to securely exchange messages over a standard TCP
    connection

It is designed for **educational and experimental purposes**,
illustrating how post-quantum cryptographic primitives can be integrated
into real systems.

------------------------------------------------------------------------

## Cryptographic Design

### 1. Post-Quantum Key Exchange

-   Uses **ML-KEM-1024 (Kyber)**
-   Server generates a keypair and sends the public key
-   Client encapsulates a shared secret and sends the ciphertext
-   Server decapsulates to obtain the same shared secret

### 2. Key Derivation

-   Uses **KKDF** to derive a 32-byte symmetric key

### 3. Secure Messaging

-   Uses **AES-256-GCM**
-   Provides confidentiality and integrity

------------------------------------------------------------------------

## Post-Quantum Context

-   ML-KEM (Kyber) has been selected by NIST as a post-quantum standard
-   Resistant to classical and quantum attacks

------------------------------------------------------------------------

## Usage

### Server

python chat_pq.py --mode server --host 0.0.0.0 --port 5000

### Client

python chat_pq.py --mode client --host `<server-ip>`{=html} --port 5000

Type /quit to exit.

------------------------------------------------------------------------

## Limitations

-   No authentication (MITM vulnerable)
-   No forward secrecy beyond session
-   No replay protection
-   No metadata protection
-   Prototype-level implementation

------------------------------------------------------------------------

## Intended Use

Educational and experimental only. Not production-ready.
