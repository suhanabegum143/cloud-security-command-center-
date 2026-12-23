# Cloud Security Command Center v6.1 — Simple sign-in + SMTP checks

**What changed**: normal login uses email + password without a second OTP, as requested. Account creation still needs a verified email when SMTP is configured; password changes and email recovery still use verification codes. Administrator notices are sent on registration and successful login.

**Security tradeoff**: Password-only login is less secure than multifactor authentication. To turn second-step login back on, add `CSCC_LOGIN_OTP=required` to `.env` and restart.

## Run in Windows PowerShell

1. Close the v6 server using Ctrl+C. Extract this v6.1 ZIP into a NEW folder (no nested folder).
2. BACK UP your old folder first. Copy the entire `data` folder from your old v6 project to this folder **while both servers are stopped**. Copy the old `.env` file from the last version that had WORKING Gmail credentials (not `.env.example`).
3. Run `node --env-file=.env server.mjs` from this folder. For password-only demo use `node server.mjs` if no `.env` exists, but note email signup/notifications will be disabled.
4. Open the localhost address printed in the terminal. Login with your existing email/password. Open **Settings → Send test email to user & admin** to check SMTP delivery. The button sends messages only to the currently signed-in admin email and configured owner address.

## Gmail SMTP settings

`.env` must contain:

```ini
CSCC_SMTP_HOST=smtp.gmail.com
CSCC_SMTP_PORT=465
CSCC_SMTP_USER=the-sender@gmail.com
CSCC_SMTP_APP_PASSWORD=your_16_character_google_app_password
CSCC_OWNER_EMAIL=admin-mailbox@gmail.com
CSCC_NOTIFY_OWNER=1
# Default: easier login without a second OTP
CSCC_LOGIN_OTP=off
```

Use a **Google App Password** generated under the same Google account as `CSCC_SMTP_USER` — not your normal account password. If Gmail returns `535`, the server reports a credential failure; create a new App Password and restart. No password or OTP is logged. NEVER upload `.env` or your SQLite `data` folder to public GitHub.

## Verify notifications

- User registration: a six-digit verification email is sent to the user, then a registration notification to the owner after successful verification.
- Existing user login: email/password login, plus a notification to the owner. If the owner email fails, login succeeds but the notification status is recorded as failed.
- For a quick check, the administrator signs in and presses **Send test email to user & admin**. If the two addresses match, only one test email is sent. The server confirming SMTP acceptance is not proof of final inbox delivery; check Inbox/Spam.

If startup reports `SMTP email: DISABLED`, the application has **not loaded usable .env SMTP credentials**. The archive intentionally does not include your private .env or SQLite data.

Run `node --test` to check old MFA compatibility, local scans, and project isolation. This is a localhost-only prototype, not a production deployment.
