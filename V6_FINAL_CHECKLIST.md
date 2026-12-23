# CSCC v6 — demonstration checklist

1. Start the server from the extracted v6 folder using `node --env-file-if-exists=.env server.mjs`.
2. Verify in the terminal that the SQLite database path points to your v6 `data/` folder and SMTP says CONFIGURED when you want email OTP.
3. Log in with an existing account and complete the emailed six-digit OTP.
4. On Overview, select an existing project or click **Load guided demo**.
5. Confirm the demo metrics show 8 assets, 9 findings, 4 vulnerabilities, and 3 scans (unless you have edited the demo).
6. Open **Scan Center**, insert practice example, and analyze locally.
7. Open **Risks & Fixes**, review a finding's remediation, and change it to Investigating.
8. Open **Reports & History** and export the selected project CSV.
9. Open **Advanced security modules** to see Projects, Assets, Data Sources, Network, Containers, Kubernetes, Compliance, etc.
10. Restart the server and verify the finding status and all demo records persist.

**Honest demo framing:** all Example Company values are fictional training data, stored locally; no live AWS account or infrastructure remediation is connected.
