Minimalistic Air-Gapped Crypto Wallet Primitives
Description
A collection of self-contained, dependency-free Python implementations for cryptocurrency wallet generation and management, specifically optimized for MicroPython and resource-constrained environments (e.g., ESP32).

Core Functionality
The library provides the following primitives:

    BIP39: Mnemonic to Seed generation (PBKDF2-HMAC-SHA512).

    BIP32: Hierarchical Deterministic (HD) key derivation.

    Secp256k1: Elliptic curve mathematics (BTC/ETH).

    Ed25519: EdDSA implementation for Solana.

    Keccak256: Hashing algorithm for Ethereum.

    Base58: Encoding for Bitcoin and Solana addresses.

Implementation Details
    Zero Dependencies: Does not rely on external libraries (like cryptography or pycryptodome). Only hashlib, hmac, and struct are required.

    Memory Efficient: Optimized for low-RAM devices.

    Air-Gapped Ready: Designed to run on hardware without network interfaces.

Hardware Requirements
To assemble a functional wallet based on these primitives, the following components are required:

    Microcontroller: ESP32 or ESP32-S3 (S3 recommended for performance).

    Display: E-Ink SPI display (e.g., Waveshare 2.9").

    Input: 3x4 Matrix Keypad.

    Power: Battery/Power bank.

Usage
    Use the provided logic to handle the key derivation path (BIP44 standard).

    Hardware-specific implementation (GPIO mapping, display refresh timing, and input handling) depends on the final PCB/breadboard layout.

    The generation process assumes physical input of entropy (e.g., dice rolls) to satisfy BIP39 standards.

Disclaimer
This project is for educational and research purposes. It is a proof-of-concept implementation. Do not use this for securing high-value assets without performing your own security audit and rigorous testing of the hardware/software integration.