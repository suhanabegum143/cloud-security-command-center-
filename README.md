**UPDATE v6.1:** See [README_FIRST.md](README_FIRST.md) for simplified sign-in, email verification, and administrator SMTP testing.

# Cloud Security Command Center v6 — polished local-first dashboard

**Start here:** [UPGRADE_FROM_V5.md](UPGRADE_FROM_V5.md) to preserve existing accounts, SMTP email OTP and data; [V6_FINAL_CHECKLIST.md](V6_FINAL_CHECKLIST.md) for demonstration.

**Run:** `node --env-file-if-exists=.env server.mjs` (Node.js 22.13+). No `npm install` required.

**What's new:** a simplified v6 Overview with project-specific metrics, severity chart, risk remediation guidance, recent local activity, SQLite and email-OTP configuration status, and collapsible advanced modules. All guided-demo records are fictional.

---

# Cloud Security Command Center v5 — Guided Demo + Full Local Dashboard

This version adds an **opt-in, separately isolated fictional Example Company workspace**, beginner-guided steps, a priority list, and a shorter main menu with advanced modules grouped together. It preserves v4 functionality and your v3 email-OTP account system.

This version restores the **original project's module structure** (Projects, Assets, Findings, Vulnerabilities, Network, Containers, Infrastructure, Kubernetes, Events, Monitoring, Compliance) while **preserving the v3 email-OTP and local-authentication backend**. It also retains Scan Lab, Settings, and beginner guidance.

The original Manus source is included as `reference/original-manus-source.zip` for reference only. The running v4 dashboard is a lightweight standalone adaptation, **not a pixel-identical copy of the original React codebase**. It does not require Manus, npm install, MySQL, Docker, or any cloud account.

## Start on Windows 11

1. Extract this ZIP, open the folder containing `server.mjs` in VS Code.
2. Node.js **22.13+** (your Node.js 24.15 is supported).
3. If creating accounts using email OTP, configure `.env` using `.env.example`. Keep credentials private.
4. Run:

   ```powershell
   node --env-file-if-exists=.env server.mjs
   ```

5. Open the local address shown (normally `http://localhost:3000`). If port 3000 is occupied, use the port shown in your terminal.

**No `npm install` needed.** `npm test` is optional and runs tests only.

## If you already use v3: preserve your account and data

Stop the **old server before copying**. Copy the complete `data` folder from v3 (especially `data/command-center.sqlite` and any SQLite journal files) into this new v5 folder. Also copy your own `.env` file from v3 into v4. **Never upload `.env`, recovery codes, or your database to a public GitHub repo.**

Start v5. Database migrations automatically add the new project, asset, vulnerabilities, report and policy tables, without deleting existing users or login settings. Existing findings/scans will be assigned to the first local project for each user the first time they open the full dashboard.

If you'd prefer a fresh account, don't copy any data and use first-run registration again.

## What works

| Area | Actual functionality |
|---|---|
| Authentication | Existing v3 email-OTP registration, two-step login, optional owner offline-TOTP, app password SMTP, per-user access, logout and password recovery |
| Projects | Create LOCAL/AWS/AZURE/GCP/KUBERNETES-labeled projects; project-specific inventory/findings/reports |
| Assets | Add and edit manual local inventory; import scanned inventory; save owner and tags |
| Findings | Inspect local scan findings and JSON-imported issues; review statuses, remediation guidance; CSV export |
| Vulnerabilities | Import Trivy JSON, review package CVEs and affected image targets; status updates; CSV export |
| Network | Filter network-related observations from saved scans / imported reports |
| Containers | Filter container observations and display Trivy import history |
| Infrastructure | Filter IaC observations and show Checkov import history |
| Kubernetes | Show relevant YAML pattern results; no cluster connection |
| Events | Audit history for project and account actions |
| Monitoring | Local scan trend visualization and severity breakdown |
| Compliance | Configurable metadata policies for owner, environment, cost-center; inventory-tag coverage only |
| Data Sources | Import compatible AWS Boto3 collector, Trivy, Checkov JSON reports up to 2 MB |
| Settings | Manage account details, password change, admin user list and activity notifications (v3 functionality) |

## Crucial safety / project scope

- **No live cloud monitoring:** AWS/Azure/GCP/Kubernetes connections are not set up. Labels such as `AWS` designate a project environment, not a connection.
- **No automatic remediation:** Updating statuses and tags changes SQLite records only. Nothing modifies your infrastructure.
- **No fake live telemetry:** Training examples are labeled; imported JSON is a scanner observation and must be independently verified.
- **No true compliance certification:** Tag coverage is **not** a CIS/NIST/SOC 2 security posture score.
- **No hosted AI assistant:** AI remediation and multi-cloud analytics from the original concept are future work; current recommendations are rule-based.
- **Email OTP requires internet:** Core local scanner and reports work without internet after sign-in, but email authentication needs SMTP and network. Owner authenticator fallback can work offline.

## Import reports

Open **Data Sources** after login and choose a project. Supported JSON report formats:

- **AWS inventory**: run optional `python tools/collect_aws_inventory.py --region us-east-1 --output aws-inventory.json` using AWS credentials configured by your normal credential chain. Requires `boto3`. The script makes *read-only API calls*; do not paste credentials into the dashboard.
- **Trivy**: `trivy image --format json --output trivy.json IMAGE_NAME` (requires Trivy installed separately).
- **Checkov**: `checkov -d PATH_TO_IAC -o json > checkov.json` (requires Checkov installed separately).

Each import replaces previous data from that same scanner source in the selected project, leaving other sources intact. Imported data may have false positives. Do not assume a green status means the real cloud environment is secured.

## Testing

```powershell
node --test prototype.test.mjs dashboard.test.mjs
```

The automated tests check account setup with TOTP, authentication guards, local scans, project isolation, asset creation/metadata updates, vulnerability status changes, and report import. SMTP relay tests were performed on the previous v3 base; real Gmail delivery still depends on your credentials and network.

Browser navigation screenshots could not be captured in this environment because browser navigation to localhost was blocked. Please verify the interface in Chrome on your Windows laptop.

## Show the finished prototype with sample data (recommended)

1. Sign in, open **Overview** and click **Load guided demo** (or **Load example company**).
2. The app creates a **separate, fictional project** named `Guided Demo · Example Company`. This is a one-click, opt-in action: it never changes a real project.
3. Use the **project dropdown** at the top to switch back to `Local Security Lab` or another real workspace.
4. The demo includes 8 fictional assets, 9 sample findings (various severity levels), 4 invented vulnerability IDs, and 3 illustrative scan records. Sources show `TRAINING`/`DEMO`.
5. Visit **Assets**, **Findings**, **Network**, **Vulnerabilities**, **Monitoring**, and **Compliance**. Change a review status and reopen the page to show that SQLite saved your change.
6. The demo can be cleared with **Settings → Clear training examples** while the sample project is selected. It never deletes real project data.

**Important:** All example records are invented for teaching, not genuine scanner reports, CVE IDs, live network traffic, or evidence of a real breach. Choosing *Resolved* means only that you marked an item reviewed; it never changes infrastructure.

## Simple demonstration script

- “The dashboard is secured using email OTP. The data stays in a SQLite database on my laptop.”
- “I can load a clearly marked fictional example company without a cloud subscription.”
- “The **Assets** page shows what resources are tracked, and **Findings** explains configuration risks.”
- “I can change a finding from Open to Investigating, and that decision persists in SQLite.”
- “**Monitoring** is a chart of stored scans, not a live cloud monitoring connection.”
- “I can scan pasted configuration or import JSON exports from real read-only scanning tools, when available.”

### Getting a fast start from your existing v4 account

**Stop the v4 server first.** Copy the *entire* v4 `data` directory and your private `.env` into the new v5 folder. Do not delete the previous folder. Run `node --env-file-if-exists=.env server.mjs`; no npm packages are needed. Open http://localhost:3000. Never upload `.env`, the SQLite database, or recovery codes to a public repository.
