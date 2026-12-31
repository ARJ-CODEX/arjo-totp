# ARJO TOTP — Guide

Two-factor authenticator for Linux. Secrets live only in an encrypted
vault on this device — no account, no cloud, no tracking.

## Vault security

- The vault is encrypted with **AES-256-GCM**; the key is derived from
  your password with **scrypt** (N=65536 for new vaults; older vaults keep
  their stored parameters and still unlock). The vault file is stored with
  owner-only permissions (0600) and written atomically.
- Secrets are never sent to the interface: the app shows codes and names
  only. Locking wipes the key from memory.
- The vault **auto-locks after 5 minutes** without use.
- Copying a code clears the clipboard after 30 seconds if it is unchanged.
- There is **no password recovery**. Keep an encrypted backup and do not
  forget the password.

## Add accounts

- Paste an `otpauth://` URI (shown by services during 2FA setup), or enter
  issuer, account and the Base32 secret manually.
- TOTP (time-based) and HOTP (counter-based), SHA1/SHA256/SHA512,
  6–8 digits, custom periods are supported.
- Duplicate accounts (same secret, issuer and account) are rejected.

## Use

- Codes refresh automatically; the bar shows time left in the period.
- Click a code to copy it. Search filters by issuer/account.
- HOTP entries advance with **Next code**; the counter is saved encrypted.

## Backup & password

- **Export encrypted backup** copies the encrypted vault file — safe to
  store elsewhere, useless without the password.
- **Import** validates the backup structure, keeps a timestamped
  pre-import copy of the current vault, then replaces it and locks;
  unlock with the backup's password.
- **Change vault password** re-encrypts everything with a fresh salt.
