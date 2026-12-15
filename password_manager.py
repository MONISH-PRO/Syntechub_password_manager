"""
SyntecHub Password Manager
--------------------------
A beginner-friendly, security-focused command-line password manager written in Python.

Security design:
- Master password key derivation: PBKDF2-HMAC-SHA256 (600,000 iterations, 16-byte random salt)
- Authenticated encryption: AES-256-GCM (32-byte key, 12-byte random nonce per save, AAD)
- Encrypted local storage: JSON envelope containing only metadata, salt, nonce, and ciphertext
- No plaintext passwords or encryption keys are ever stored on disk or hardcoded
"""

from __future__ import annotations

import base64
from datetime import datetime, timezone
import getpass
import json
import os
from pathlib import Path
import secrets
import string
import sys
from typing import Any

try:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
except ImportError:
    print(
        "Error: The 'cryptography' library is required.\n"
        "Install it with: pip install cryptography",
        file=sys.stderr,
    )
    sys.exit(1)


VAULT_FILE = Path("vault.json")
VAULT_VERSION = 1
VAULT_AAD = b"syntechub-password-manager-v1"

PBKDF2_ITERATIONS = 600_000
SALT_SIZE = 16
NONCE_SIZE = 12
KEY_SIZE = 32  # 256 bits for AES-256

MIN_MASTER_PASSWORD_LENGTH = 8
MAX_LOGIN_ATTEMPTS = 3


class VaultError(Exception):
    """Raised when a vault operation fails due to invalid data or authentication."""


def _b64_encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64_decode(value: str, field_name: str) -> bytes:
    if not isinstance(value, str) or not value:
        raise VaultError(f"Vault file is corrupted: invalid '{field_name}' field.")
    try:
        return base64.b64decode(value.encode("ascii"), validate=True)
    except Exception as exc:
        raise VaultError(f"Vault file is corrupted: invalid base64 in '{field_name}'.") from exc


def derive_key(
    master_password: str,
    salt: bytes,
    iterations: int = PBKDF2_ITERATIONS,
) -> bytes:
    """Derive a 256-bit encryption key from the master password using PBKDF2-HMAC-SHA256."""
    if not master_password:
        raise VaultError("Master password cannot be empty.")
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=salt,
        iterations=iterations,
    )
    return kdf.derive(master_password.encode("utf-8"))


def encrypt_vault(
    payload: dict[str, Any],
    key: bytes,
    salt: bytes,
    iterations: int = PBKDF2_ITERATIONS,
) -> dict[str, Any]:
    """Serialize and encrypt the vault payload with AES-256-GCM."""
    nonce = os.urandom(NONCE_SIZE)
    plaintext = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, VAULT_AAD)

    return {
        "version": VAULT_VERSION,
        "kdf": {
            "algorithm": "PBKDF2-HMAC-SHA256",
            "iterations": iterations,
            "salt": _b64_encode(salt),
        },
        "cipher": {
            "algorithm": "AES-256-GCM",
            "nonce": _b64_encode(nonce),
        },
        "ciphertext": _b64_encode(ciphertext),
    }


def decrypt_vault(
    envelope: dict[str, Any],
    master_password: str,
) -> tuple[dict[str, Any], bytes, bytes, int]:
    """Verify the envelope format, derive the key, and decrypt with AES-256-GCM."""
    try:
        version = envelope["version"]
        kdf_info = envelope["kdf"]
        cipher_info = envelope["cipher"]
        ciphertext_b64 = envelope["ciphertext"]
    except (KeyError, TypeError) as exc:
        raise VaultError("Vault file format is invalid or corrupted.") from exc

    if version != VAULT_VERSION:
        raise VaultError(f"Unsupported vault version: {version}.")

    if kdf_info.get("algorithm") != "PBKDF2-HMAC-SHA256":
        raise VaultError("Unsupported KDF algorithm in vault file.")

    if cipher_info.get("algorithm") != "AES-256-GCM":
        raise VaultError("Unsupported encryption algorithm in vault file.")

    iterations = kdf_info.get("iterations")
    if not isinstance(iterations, int) or iterations < 100_000:
        raise VaultError("Vault file contains invalid KDF iteration count.")

    salt = _b64_decode(kdf_info.get("salt", ""), "kdf.salt")
    nonce = _b64_decode(cipher_info.get("nonce", ""), "cipher.nonce")
    ciphertext = _b64_decode(ciphertext_b64, "ciphertext")

    if len(salt) != SALT_SIZE or len(nonce) != NONCE_SIZE:
        raise VaultError("Vault cryptographic parameters have invalid lengths.")

    key = derive_key(master_password, salt, iterations)
    aesgcm = AESGCM(key)

    try:
        plaintext = aesgcm.decrypt(nonce, ciphertext, VAULT_AAD)
    except InvalidTag as exc:
        raise VaultError("Incorrect master password or tampered vault data.") from exc

    try:
        payload = json.loads(plaintext.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise VaultError("Decrypted vault data is corrupted.") from exc

    if not isinstance(payload, dict) or not isinstance(payload.get("accounts"), list):
        raise VaultError("Decrypted vault structure is invalid.")

    return payload, key, salt, iterations


def generate_strong_password(length: int = 16) -> str:
    """Generate a cryptographically random password containing mixed character classes."""
    if length < 12:
        length = 12

    lower = string.ascii_lowercase
    upper = string.ascii_uppercase
    digits = string.digits
    symbols = "!@#$%^&*()-_=+[]{}:;,.?"
    all_chars = lower + upper + digits + symbols

    chars = [
        secrets.choice(lower),
        secrets.choice(upper),
        secrets.choice(digits),
        secrets.choice(symbols),
    ]
    chars.extend(secrets.choice(all_chars) for _ in range(length - len(chars)))
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


class PasswordVault:
    """Manages encrypted credential storage backed by a local JSON file."""

    def __init__(self, vault_path: Path = VAULT_FILE) -> None:
        self.vault_path = Path(vault_path)
        self._key: bytes | None = None
        self._salt: bytes | None = None
        self._iterations: int = PBKDF2_ITERATIONS
        self._accounts: list[dict[str, str]] = []

    def exists(self) -> bool:
        """Return True if the encrypted vault file already exists on disk."""
        return self.vault_path.is_file()

    def is_unlocked(self) -> bool:
        """Return True if the vault has been unlocked in the current session."""
        return self._key is not None

    def create(self, master_password: str) -> None:
        """Initialize a new encrypted vault protected by the given master password."""
        if self.exists():
            raise VaultError("A vault file already exists.")
        if len(master_password) < MIN_MASTER_PASSWORD_LENGTH:
            raise VaultError(
                f"Master password must be at least {MIN_MASTER_PASSWORD_LENGTH} characters long."
            )

        salt = os.urandom(SALT_SIZE)
        key = derive_key(master_password, salt, PBKDF2_ITERATIONS)

        self._salt = salt
        self._key = key
        self._iterations = PBKDF2_ITERATIONS
        self._accounts = []
        self.save()

    def unlock(self, master_password: str) -> None:
        """Load and decrypt the existing vault file using the master password."""
        if not self.exists():
            raise VaultError("Vault file does not exist.")

        try:
            raw_text = self.vault_path.read_text(encoding="utf-8")
            envelope = json.loads(raw_text)
        except OSError as exc:
            raise VaultError(f"Could not read vault file: {exc}") from exc
        except json.JSONDecodeError as exc:
            raise VaultError("Vault file is not valid JSON.") from exc

        payload, key, salt, iterations = decrypt_vault(envelope, master_password)
        self._accounts = payload["accounts"]
        self._key = key
        self._salt = salt
        self._iterations = iterations

    def save(self) -> None:
        """Encrypt the current vault state with a fresh nonce and write atomically to disk."""
        if self._key is None or self._salt is None:
            raise VaultError("Vault is locked. Unlock it before saving.")

        envelope = encrypt_vault(
            {"accounts": self._accounts},
            self._key,
            self._salt,
            self._iterations,
        )

        self.vault_path.parent.mkdir(parents=True, exist_ok=True)
        temp_path = self.vault_path.with_name(f".{self.vault_path.name}.tmp")
        try:
            temp_path.write_text(json.dumps(envelope, indent=2), encoding="utf-8")
            try:
                os.chmod(temp_path, 0o600)
            except OSError:
                # Best effort on platforms such as Windows where POSIX modes differ.
                pass
            os.replace(temp_path, self.vault_path)
        except OSError as exc:
            if temp_path.exists():
                temp_path.unlink(missing_ok=True)
            raise VaultError(f"Failed to save vault file: {exc}") from exc

    def lock(self) -> None:
        """Clear sensitive key material and cached accounts from memory."""
        self._key = None
        self._salt = None
        self._accounts = []

    def _require_unlocked(self) -> None:
        if not self.is_unlocked():
            raise VaultError("Authentication required: vault is locked.")

    def add_account(self, website: str, username: str, password: str) -> dict[str, str]:
        """Add a new credential entry and persist the encrypted vault."""
        self._require_unlocked()
        website_clean = website.strip()
        username_clean = username.strip()

        if not website_clean:
            raise VaultError("Website name cannot be empty.")
        if not username_clean:
            raise VaultError("Username cannot be empty.")
        if not password:
            raise VaultError("Password cannot be empty.")

        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        entry = {
            "website": website_clean,
            "username": username_clean,
            "password": password,
            "created_at": now,
        }
        self._accounts.append(entry)
        self.save()
        return {
            "website": entry["website"],
            "username": entry["username"],
            "created_at": entry["created_at"],
        }

    def list_accounts(self) -> list[dict[str, str]]:
        """Return safe account summaries without exposing passwords."""
        self._require_unlocked()
        return [
            {
                "website": item["website"],
                "username": item["username"],
                "created_at": item.get("created_at", "Unknown"),
            }
            for item in self._accounts
        ]

    def search_accounts(self, query: str) -> list[tuple[int, dict[str, str]]]:
        """Search saved accounts by website or username (case-insensitive)."""
        self._require_unlocked()
        term = query.strip().lower()
        if not term:
            return []

        results: list[tuple[int, dict[str, str]]] = []
        for idx, item in enumerate(self._accounts):
            if term in item["website"].lower() or term in item["username"].lower():
                results.append(
                    (
                        idx,
                        {
                            "website": item["website"],
                            "username": item["username"],
                            "created_at": item.get("created_at", "Unknown"),
                        },
                    )
                )
        return results

    def get_account(self, index: int) -> dict[str, str]:
        """Retrieve full details (including password) for a single authenticated lookup."""
        self._require_unlocked()
        if index < 0 or index >= len(self._accounts):
            raise VaultError("Invalid account selection.")
        return dict(self._accounts[index])

    def delete_account(self, index: int) -> dict[str, str]:
        """Delete an account by index and persist the updated encrypted vault."""
        self._require_unlocked()
        if index < 0 or index >= len(self._accounts):
            raise VaultError("Invalid account selection.")
        removed = self._accounts.pop(index)
        self.save()
        return {
            "website": removed["website"],
            "username": removed["username"],
        }


# ---------------------------------------------------------------------------
# Command-Line Interface
# ---------------------------------------------------------------------------

LINE_WIDTH = 56


def print_banner() -> None:
    print("=" * LINE_WIDTH)
    print("         SYNTECHUB SECURE PASSWORD MANAGER")
    print("      AES-256-GCM Encrypted | PBKDF2-HMAC-SHA256")
    print("=" * LINE_WIDTH)


def print_menu() -> None:
    print("\n" + "-" * LINE_WIDTH)
    print("Main Menu:")
    print("  [1] Add new account")
    print("  [2] Retrieve saved password")
    print("  [3] Search saved accounts")
    print("  [4] List all saved accounts")
    print("  [5] Delete an account")
    print("  [6] Lock and exit")
    print("-" * LINE_WIDTH)


def prompt_non_empty(label: str) -> str:
    while True:
        value = input(label).strip()
        if value:
            return value
        print("Input cannot be empty. Please try again.")


def prompt_secret(label: str) -> str:
    while True:
        value = getpass.getpass(label)
        if value:
            return value
        print("Value cannot be empty. Please try again.")


def print_account_table(items: list[tuple[int, dict[str, str]]]) -> None:
    """Display account summaries in a clean table without printing passwords."""
    if not items:
        print("\nNo matching accounts found.")
        return

    print(f"\n{'#':<4} {'Website':<22} {'Username':<22} {'Added'}")
    print("-" * 68)
    for display_num, entry in items:
        website = entry["website"][:20] + ".." if len(entry["website"]) > 22 else entry["website"]
        username = entry["username"][:20] + ".." if len(entry["username"]) > 22 else entry["username"]
        print(f"{display_num:<4} {website:<22} {username:<22} {entry['created_at']}")


def setup_master_password(vault: PasswordVault) -> bool:
    print("\nNo existing vault found. Let's create your encrypted vault.")
    print(f"Master password must be at least {MIN_MASTER_PASSWORD_LENGTH} characters long.")

    while True:
        master_pw = prompt_secret("Create master password: ")
        if len(master_pw) < MIN_MASTER_PASSWORD_LENGTH:
            print(f"Please use at least {MIN_MASTER_PASSWORD_LENGTH} characters.")
            continue

        confirm_pw = prompt_secret("Confirm master password: ")
        if master_pw != confirm_pw:
            print("Passwords do not match. Please try again.")
            continue

        try:
            vault.create(master_pw)
        except VaultError as exc:
            print(f"Error: {exc}")
            return False

        print(f"\nVault created and encrypted successfully at '{vault.vault_path}'.")
        return True


def login_master_password(vault: PasswordVault) -> bool:
    print(f"\nEncrypted vault found at '{vault.vault_path}'.")
    for attempt in range(1, MAX_LOGIN_ATTEMPTS + 1):
        master_pw = prompt_secret("Enter master password: ")
        try:
            vault.unlock(master_pw)
            print("\nAuthentication successful. Vault unlocked.")
            return True
        except VaultError as exc:
            remaining = MAX_LOGIN_ATTEMPTS - attempt
            print(f"Authentication failed: {exc}")
            if "corrupted" in str(exc).lower() or "invalid" in str(exc).lower() or "unsupported" in str(exc).lower():
                return False
            if remaining > 0:
                print(f"Attempts remaining: {remaining}")
    print("\nMaximum login attempts reached. Exiting.")
    return False


def select_account_index(accounts: list[dict[str, str]], action_label: str) -> int | None:
    """Display saved accounts and let the user pick one by 1-based number."""
    if not accounts:
        print("\nYour vault has no saved accounts yet.")
        return None

    numbered = [(idx + 1, item) for idx, item in enumerate(accounts)]
    print_account_table(numbered)

    choice = input(f"\nEnter account # to {action_label} (or press Enter to cancel): ").strip()
    if not choice:
        print("Cancelled.")
        return None

    if not choice.isdigit():
        print("Please enter a valid number.")
        return None

    selected = int(choice)
    if selected < 1 or selected > len(accounts):
        print("Selection out of range.")
        return None

    return selected - 1


def handle_add_account(vault: PasswordVault) -> None:
    print("\n--- Add New Account ---")
    website = prompt_non_empty("Website name (e.g., github.com): ")
    username = prompt_non_empty("Username / Email: ")

    use_generated = input("Generate a strong random password? (y/N): ").strip().lower()
    if use_generated == "y":
        length_input = input("Password length [default 16]: ").strip()
        length = int(length_input) if length_input.isdigit() else 16
        password = generate_strong_password(length)
        generated = True
    else:
        password = prompt_secret("Account password (input hidden): ")
        generated = False

    try:
        saved = vault.add_account(website, username, password)
        print(f"\nSaved encrypted entry for '{saved['website']}' ({saved['username']}).")
        if generated:
            print(f"Generated password (save or note if needed): {password}")
    except VaultError as exc:
        print(f"Error: {exc}")


def handle_retrieve_password(vault: PasswordVault) -> None:
    print("\n--- Retrieve Saved Password ---")
    accounts = vault.list_accounts()
    idx = select_account_index(accounts, "retrieve")
    if idx is None:
        return

    try:
        account = vault.get_account(idx)
    except VaultError as exc:
        print(f"Error: {exc}")
        return

    print("\nAccount Details:")
    print(f"  Website  : {account['website']}")
    print(f"  Username : {account['username']}")
    print(f"  Password : {account['password']}")


def handle_search_accounts(vault: PasswordVault) -> None:
    print("\n--- Search Saved Accounts ---")
    query = prompt_non_empty("Search by website or username: ")
    matches = vault.search_accounts(query)

    if not matches:
        print(f"\nNo accounts matched '{query}'.")
        return

    display_rows = [(i + 1, item) for i, (_, item) in enumerate(matches)]
    print_account_table(display_rows)

    reveal = input("\nEnter result # to reveal its password (or press Enter to return): ").strip()
    if not reveal:
        return

    if not reveal.isdigit():
        print("Invalid selection.")
        return

    pos = int(reveal) - 1
    if pos < 0 or pos >= len(matches):
        print("Selection out of range.")
        return

    vault_idx = matches[pos][0]
    account = vault.get_account(vault_idx)
    print("\nAccount Details:")
    print(f"  Website  : {account['website']}")
    print(f"  Username : {account['username']}")
    print(f"  Password : {account['password']}")


def handle_list_accounts(vault: PasswordVault) -> None:
    print("\n--- Saved Accounts ---")
    accounts = vault.list_accounts()
    if not accounts:
        print("\nNo accounts saved yet.")
        return
    print_account_table([(idx + 1, item) for idx, item in enumerate(accounts)])


def handle_delete_account(vault: PasswordVault) -> None:
    print("\n--- Delete Account ---")
    accounts = vault.list_accounts()
    idx = select_account_index(accounts, "delete")
    if idx is None:
        return

    target = accounts[idx]
    confirm = input(
        f"Delete '{target['website']}' ({target['username']})? This cannot be undone (y/N): "
    ).strip().lower()
    if confirm != "y":
        print("Deletion cancelled.")
        return

    try:
        removed = vault.delete_account(idx)
        print(f"\nDeleted '{removed['website']}' ({removed['username']}).")
    except VaultError as exc:
        print(f"Error: {exc}")


def run_cli(vault: PasswordVault | None = None) -> None:
    """Run the interactive command-line interface."""
    vault = vault or PasswordVault()
    print_banner()

    if vault.exists():
        authenticated = login_master_password(vault)
    else:
        authenticated = setup_master_password(vault)

    if not authenticated:
        return

    try:
        while True:
            print_menu()
            choice = input("Select an option (1-6): ").strip()

            if choice == "1":
                handle_add_account(vault)
            elif choice == "2":
                handle_retrieve_password(vault)
            elif choice == "3":
                handle_search_accounts(vault)
            elif choice == "4":
                handle_list_accounts(vault)
            elif choice == "5":
                handle_delete_account(vault)
            elif choice == "6":
                print("\nLocking vault and exiting. Goodbye!")
                break
            else:
                print("Invalid option. Please choose a number between 1 and 6.")
    finally:
        vault.lock()


def main() -> None:
    try:
        run_cli()
    except (KeyboardInterrupt, EOFError):
        print("\n\nSession interrupted. Vault locked safely.")


if __name__ == "__main__":
    main()
