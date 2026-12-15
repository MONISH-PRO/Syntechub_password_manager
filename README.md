# SyntecHub Password Manager

A beginner-friendly, security-focused command-line password manager built in Python for the SyntecHub internship project. It protects your credentials locally using **PBKDF2-HMAC-SHA256** key derivation and **AES-256-GCM** authenticated encryption.

## Features

- **Master Password Protection**: Creates and verifies a master password before granting access to the vault (hidden terminal input via `getpass`).
- **AES-256-GCM Authenticated Encryption**: Protects confidentiality and integrity of all stored accounts; detects wrong passwords or tampered vault files automatically.
- **PBKDF2 Key Derivation**: Derives the 256-bit encryption key from your master password using `PBKDF2-HMAC-SHA256` with `600,000` iterations and a random 16-byte salt.
- **Add Accounts & Password Generator**: Store website names, usernames, and passwords, with an optional strong random password generator (`secrets` module).
- **Retrieve Saved Passwords**: Reveal a specific account's password only when explicitly requested after authentication.
- **Search & List Accounts**: Filter saved accounts by website or username (case-insensitive) without exposing passwords in list views.
- **Delete Accounts**: Remove saved accounts with explicit confirmation and immediate re-encryption.
- **Encrypted Local JSON Storage**: Saves only the encrypted payload, nonce, salt, and KDF/cipher metadata in `vault.json`.

## Security Design

- **No plaintext secrets on disk**: All website credentials are serialized and encrypted before writing to `vault.json`.
- **No hardcoded keys**: Encryption keys are derived dynamically from the master password and cleared from memory on exit.
- **Authenticated encryption (AEAD)**: Uses `AES-256-GCM` with a fresh random 12-byte nonce on every save and associated authenticated data (`syntechub-password-manager-v1`).
- **Atomic file writes**: Writes updates to a temporary file first and replaces `vault.json` atomically to avoid corrupting the vault if interrupted.
- **Minimal password exposure**: Master password and manual account password prompts are hidden, and overview/search tables omit passwords.

## Project Structure

```text
Syntechub_password_manager/
├── password_manager.py   # Main CLI application and encryption vault logic
├── README.md             # Project documentation and setup instructions
└── .gitignore            # Excludes vault.json, virtualenvs, and cache files
```

## Prerequisites

- Python **3.10+** (tested on Python 3.13)
- `cryptography` library

## Setup & Installation

1. **Clone or download the repository**:
   ```bash
   git clone <your-repo-url>
   cd Syntechub_password_manager
   ```

2. **Create and activate a virtual environment (recommended)**:
   - Windows (PowerShell):
     ```powershell
     python -m venv .venv
     .\.venv\Scripts\Activate.ps1
     ```
   - macOS / Linux:
     ```bash
     python3 -m venv .venv
     source .venv/bin/activate
     ```

3. **Install dependencies**:
   ```bash
   pip install cryptography
   ```

## Usage

Run the application from the project directory:

```bash
python password_manager.py
```

### First-Time Setup
On the first run, no `vault.json` exists yet. You will be asked to create and confirm a master password (minimum 8 characters). This creates your encrypted `vault.json`.

### Main Menu Options
Once authenticated, you can choose from:
1. **Add new account** — Enter website, username, and either type a hidden password or generate a random password.
2. **Retrieve saved password** — Select an account to view its stored password.
3. **Search saved accounts** — Search by website or username, and optionally reveal a selected result's password.
4. **List all saved accounts** — View saved websites and usernames without displaying passwords.
5. **Delete an account** — Permanently remove an account after confirmation.
6. **Lock and exit** — Clear key material from memory and exit safely.

## Encrypted Vault Format (`vault.json`)

The local `vault.json` file stores only non-secret cryptographic parameters and the authenticated ciphertext—never plaintext passwords:

```json
{
  "version": 1,
  "kdf": {
    "algorithm": "PBKDF2-HMAC-SHA256",
    "iterations": 600000,
    "salt": "<base64-16-byte-salt>"
  },
  "cipher": {
    "algorithm": "AES-256-GCM",
    "nonce": "<base64-12-byte-nonce>"
  },
  "ciphertext": "<base64-encrypted-payload-and-gcm-tag>"
}
```

> **Note:** `vault.json` is listed in `.gitignore` so personal encrypted vaults are not committed to GitHub.
