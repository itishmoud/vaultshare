# ADR 0001: Envelope Encryption and Atomic Single-View Reveal

## Status

Accepted

## Context

VaultShare stores user-submitted secrets until a recipient opens a one-time link or the note expires/is revoked. Two high-impact failure modes must be prevented:

1. **Database Compromise:** Storing plaintext or encrypting every note with a single static key increases blast radius and complicates key rotation.
2. **Double-Reveal Race Condition & Bot Pre-Fetch:** If reveal logic performs `SELECT` then `UPDATE` in separate steps, concurrent HTTP requests can both read and decrypt the same one-time secret. Additionally, chat clients and email scanners issue `GET` requests for link previews, which would burn single-step `GET` links.

## Decision

1. **Envelope Encryption (`app/crypto.py`):**
   - Generate a unique Fernet DEK per note (`Fernet.generate_key()`).
   - Encrypt the note plaintext with the per-note DEK (`encrypted_payload`).
   - Encrypt the DEK with the environment `MASTER_KEY` (`wrapped_dek`).
   - Store only `encrypted_payload`, `wrapped_dek`, and `sha256(raw_token)` (`token_hash`).
2. **Two-Step Reveal with Atomic Conditional Update (`app/routes/notes.py`):**
   - `GET /s/{raw_token}` performs a read-only availability check and returns a CSRF-protected confirmation form without decrypting or modifying the row.
   - `POST /s/{raw_token}/reveal` executes a single atomic statement:
     ```sql
     UPDATE notes
     SET revealed_at = :now
     WHERE token_hash = :hash
       AND revealed_at IS NULL
       AND revoked_at IS NULL
       AND expires_at > :now
     RETURNING id, encrypted_payload, wrapped_dek
     ```
   - If 0 rows are returned, the server rolls back and responds with HTTP `410`.
   - If 1 row is returned, the server decrypts the secret, overwrites `encrypted_payload` and `wrapped_dek` with `""`, records a `note_revealed` audit event, commits, and returns the plaintext once with `Cache-Control: no-store` and `Referrer-Policy: no-referrer`.

## Consequences

- **Positive:** Guarantees at-most-once redemption under concurrent load on both PostgreSQL (row lock + MVCC re-check) and SQLite (serialized write lock), prevents link-preview bots from burning secrets, and eliminates residual ciphertext after redemption or revocation.
- **Trade-offs:** Recipients must make one extra click to reveal a secret, and `MASTER_KEY` rotation requires a migration script to re-wrap `wrapped_dek` values for still-active notes.
