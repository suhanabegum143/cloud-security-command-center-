# Upgrade from CSCC v5 to CSCC v6 (Windows 11)

**Your existing account and SMTP configuration can be preserved.** The dashboard UI is the main change. Server-side login, email OTP, fallback authenticator, sessions, SMTP implementation, and SQLite schema are unchanged. The server's startup banner now says v6.

## First back up your existing v5 installation

1. Stop your old server in VS Code with **Ctrl+C**.
2. Keep your entire `CSCC_v5_Ready_To_Run` folder as a backup. Don't delete or overwrite it.
3. Extract the **v6 ZIP into a separate folder**, rather than over v5.
4. Copy your **entire `data` folder** from the old working v5 project into the new v6 folder. If a `data` folder exists in v6, back it up before replacing it. The `data` folder contains your `command-center.sqlite` database and any SQLite journal files.
5. Copy your working **`.env`** file from v5 into the v6 folder. Copy `.env` using File Explorer or PowerShell; do not post its contents anywhere. The new ZIP does not contain your secrets.
6. Open the new v6 folder (the folder containing `server.mjs`) in VS Code.
7. Run:

```powershell
node --env-file-if-exists=.env server.mjs
```

8. In the terminal, check `Email OTP: CONFIGURED` and `Administrator notifications: CONFIGURED`. These messages mean the SMTP settings were loaded; they do **not** guarantee delivery. Test with your own inbox.
9. Open `http://localhost:3000` (or the port shown), sign in using the same account, and complete your normal email OTP step.
10. If the screen looks like v5, press **Ctrl+Shift+R** to reload cached JavaScript/CSS.

**Do not copy `server.mjs`, `security.mjs`, `email.mjs` or `public/app.js` from your v5 folder over the new v6 project.** Only migrate `.env` and `data/`.

## What changed

- Cleaner sidebar: Overview, Scan Center, Risks & Fixes, Reports & History, Settings, expandable Advanced Modules.
- Dashboard project selector, guided-demo badge, project-specific counters, severity chart, top-priority risk guidance, local storage and SMTP status panels, and a 3-step workflow.
- Demo/project counts reflect your actual saved SQLite records, not hardcoded numbers. The Example Company guided demo loads 8 assets, 9 findings, 4 vulnerabilities, and 3 scan records unless you have changed or removed them.
- Reports & History includes a project-specific CSV export.
- No new npm packages or cloud dependencies.

## Important limitations

- This is a local-first prototype, not an integrated live cloud monitoring service. It scans text rules and can import reports, but cannot automatically remediate live cloud resources.
- SQLite is stored locally. **Back it up**, and do not store `.env` or authentication recovery codes in a public repository.
- Email OTP and administrator notifications require working SMTP and internet access; an offline authenticator fallback is available for administrators.
- No change has been made to the account database schema or SMTP credentials.
