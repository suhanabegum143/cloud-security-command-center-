# Upgrade from CSCC v4 (Windows 11)

1. Stop v4 in the old VS Code terminal: press `Ctrl + C`.
2. Extract the **new v5 ZIP** to a new folder. The ZIP contains `server.mjs` **at its root**: opening the extracted folder should show `server.mjs` immediately, without entering another inner project directory.
3. Copy your private **`.env`** and complete **`data`** folder from your old `CSCC_v4_Full_Dashboard` project to the new v5 folder. Do not overwrite the original v4 copy or post these files online. If the old `.env` has working Gmail App Password settings, reuse it.
4. In VS Code, open the v5 folder containing `server.mjs`. Run:

```powershell
node --env-file-if-exists=.env server.mjs
```

5. Browse to `http://localhost:3000` (or the port shown). Sign in using your existing email OTP account. From Overview, click **Load guided demo**. Choose **Guided Demo · Example Company** in the project picker to switch back later.
6. See the sample assets in **Assets** and review **Findings**. Status changes are saved to local SQLite. Real projects are kept separate.

**No npm install needed.** Node.js v24.15.0 is compatible.

If you see `Cannot find module server.mjs`, run `Get-ChildItem -Recurse -Filter server.mjs | Select-Object FullName` and `cd` to that file's parent directory.

Email OTP needs SMTP and internet; local dashboard/scanner run offline after sign-in. No live AWS/Kubernetes access is implied.

For a clean demo without copying a v4 account, you can omit `data` but will need to register a new admin account and configure email/TOTP.
