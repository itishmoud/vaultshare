# 07 - User Guide

## 1. Create an Account & Sign In

1. Open VaultShare (`/` redirects guests to `/login`).
2. Click **Create one** to open `/register`, enter your email and password, and submit.
3. After signing in, visit `/dashboard` (or `/` which automatically redirects logged-in users to `/dashboard`).

## 2. Create a One-Time Secret Link

1. On `/dashboard`, paste your secret text into the **Secret** field.
2. VaultShare automatically runs the sensitivity advisor as you type (or click **Check Sensitivity**) and displays a sensitivity badge (`High`, `Medium`, or `Low`), confidence score, advisory message, and suggested expiry (`10m`, `1h`, or `24h`).
3. Click **Apply suggestion** to adopt the recommended expiry, or select any expiry (`10 minutes`, `1 hour`, `24 hours`, `7 days`) directly.
4. Click **Create Secret Link**.
5. Copy the generated `/s/...` link from the confirmation screen immediately. The raw token is never stored and cannot be recovered if you leave the page.

## 3. Manage or Revoke Notes

- The **Your Notes** table on `/dashboard` lists every note's short ID, creation timestamp, expiry timestamp, status badge (`Active`, `Revealed`, `Revoked`, or `Expired`), and sensitivity badge.
- Click **Revoke** on any `Active` note to permanently invalidate its share link and erase its stored ciphertext before anyone views it.

## 4. Reveal a Secret (Recipient)

1. Open the shared `/s/{token}` link. No account is required.
2. Opening the link shows a confirmation page and does **not** consume the secret (preventing messaging apps from burning links during URL preview).
3. Click **Reveal Secret** to decrypt and view the secret once. Refreshing or revisiting the link afterward shows a generic unavailable message (`410`).
