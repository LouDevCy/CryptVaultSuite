# 🔒 CryptVaultSuite

An ultra-secure, local file-encryption vault and secure scratchpad designed to protect sensitive assets from forensic recovery and unauthorized access. Built purely in Python utilizing enterprise-grade cryptographic standards.

---

## Core Security Architecture

CryptVaultSuite doesn't just obfuscate files; it implements rigorous cryptographic safety loops and memory hygiene practices to defend against local and physical threats.

### Technical Specifications
*   **Cipher Engine:** AES-256-GCM (Galois/Counter Mode) providing authenticated encryption (both confidentiality and tamper-proof integrity validation).
*   **Key Derivation Function:** PBKDF2HMAC leveraging a SHA-256 hash array stretched across **400,000 iterations** combined with a cryptographically secure random salt to neutralize GPU brute-force attempts.
*   **Multi-Factor Authentication:** Supports a secondary hardware factor by allowing users to bind any binary file as a static keyfile token.

---

## Key Features

### Local File Vault Manager
*   **Authenticated Sweeps:** Targets sensitive extensions to isolate user data while safely bypassing critical system architecture files.
*   **Tamper Detection:** Automatically tracks the structural integrity of files. If a single bit of a `.locked` file is altered, the engine flags it and blocks decryption.
*   **Forensic Fingerprinting:** Computes a SHA-256 block-read checksum (processed in 64KB chunks to optimize memory heap limits) to verify digital asset integrity.

### Direct-to-Ciphertext Notes Editor
*   **Zero Plaintext Swaps:** Text written inside the built-in scratchpad passes straight into volatile RAM and onto the disk sector layout as encrypted ciphertext.
*   **Cache Isolation:** Bypasses unencrypted temp files or system swap space caches, ensuring forensic recovery tools find nothing to scrape.

### Automated Safety Watchdog
*   Monitors the active workspace for exposed plaintext files.
*   Initiates an asynchronous background loop that triggers an **automated folder lockdown** if the system remains idle for 5 minutes.

### Scorched-Earth Panic Protocol
*   **Instantly Armed:** Bound globally to the `Escape` key or `Ctrl+Shift+L` hotkeys for immediate low-latency activation.
*   **Volatile RAM Flush:** Immediately flushes password credentials from the application state, clears the secure scratchpad buffer, minimizes the UI, and seals any open target files back to disk.

---

## Quick Reference: Feature Summary

| Component | Protection Mechanism | Forensic Footprint | Threat Vector Mitigated |
| :--- | :--- | :--- | :--- |
| **File Encryption** | AES-256-GCM + PBKDF2 | None (Encrypted Payload) | Unauthorized local file access |
| **Secure Scratchpad** | Direct Memory-to-Disk Pipe | Zero temporary disk writes | Drive scraping & swap cache leakage |
| **Safety Watchdog** | 5-Minute Inactivity Timer | Auto-seals active vault | Unattended workstation compromise |
| **Panic Protocol** | Global Hotkey RAM Flush | Wiped memory strings | Cold-boot & forced memory dump grabs |

---

## Tech Stack

*   **Language:** Python 3.14
*   **Cryptography:** `cryptography.hazmat` primitives
*   **GUI Framework:** Tkinter / TTK (Clam theme architecture)

---

> ⚠️ **Security Warning:** This utility operates purely locally. There are no password recovery mechanisms or backdoors. If you lose your master credentials or delete your `encryption.salt` tracking block, your data cannot be recovered.

