# ☁️ Cloud Security Command Center (CSCC)

**A local-first security dashboard for exploring cloud security risks, reviewing findings, and learning how security teams organise their work.**

Cloud Security Command Center (CSCC) is a hands-on project built to bring useful security information into one place. It combines a local dashboard, configuration scanning, imported security reports, and a SQLite database — so you can explore the workflow without needing a paid cloud account.

> **Project status:** Working local prototype. It is not a production cloud security platform, and it does not continuously monitor or change live cloud infrastructure.

---

## 👋 What can I do with it?

- **Sign in locally** and manage a user account.
- **Organise projects and assets** in a single dashboard.
- **Scan configuration files** for selected security issues.
- **Review findings and vulnerabilities**, including severity and remediation guidance.
- **Import reports** from supported tools such as Trivy and Checkov.
- **Explore activity and scan trends** through the dashboard.
- **Keep local records** in SQLite, including review-status changes.
- **Try the guided demo** using clearly labelled fictional data.

The goal is simple: make security findings easier to understand, investigate, and track — without pretending that a local prototype is connected to a real cloud estate.

## 🧰 Built with

| Part | Technology |
|---|---|
| Runtime / backend | Node.js (ES modules) |
| Frontend | HTML, CSS, JavaScript |
| Local database | SQLite |
| Authentication | Local account system, password security, optional email OTP / authenticator support |
| Security inputs | Configuration scanner, Trivy JSON, Checkov JSON, optional AWS inventory collector |
| Tests | Node.js built-in test runner |

## 🚀 Run it locally

### Requirements

- Windows 11, macOS, or Linux
- **Node.js 22.13 or newer** (Node.js 24 is supported)

No `npm install` is required for the current version.

### 1. Get the project

Clone the repository:

```bash
git clone https://github.com/suhanabegum143/cloud-security-command-center-.git
cd cloud-security-command-center-
```

Or download the repository as a ZIP and extract it.

### 2. Start the server

From the project folder, run:

```bash
node --env-file-if-exists=.env server.mjs
```

On Windows, you can also use `START_WINDOWS.bat` if you prefer launching it that way.

### 3. Open the dashboard

Visit:

```text
http://localhost:3000
```

If port 3000 is already in use, check the terminal for the port the server selected.

### 4. Optional: configure email

Email-based verification and notifications need SMTP settings. Start with the example file:

```powershell
Copy-Item .env.example .env
```

Then edit `.env` with your own SMTP details. **Never commit or share your real `.env` file, app passwords, recovery codes, or database.** The repository's `.env.example` contains placeholders only.

For the simplified sign-in flow and administrator SMTP test, see [README_FIRST.md](README_FIRST.md).

## 🔍 What is included?

| Area | What it does |
|---|---|
| Overview | Displays project-level summaries, severity breakdowns, recent activity, and scan information |
| Scan Center | Runs the available local configuration checks |
| Risks & Fixes | Helps review findings, their severity, and suggested remediation |
| Assets & Projects | Stores local project and asset information |
| Vulnerabilities | Supports reviewing imported vulnerability data |
| Data imports | Accepts supported AWS inventory, Trivy, and Checkov JSON reports |
| Events & Reports | Shows locally recorded activity and report information |
| Settings | Provides account and application configuration options |

Exact modules and available actions depend on the selected project and the data you have added.

## 🧪 Importing reports

CSCC can work with reports produced by external tools. Those tools may need to be installed separately.

- **Trivy:** export an image scan as JSON, for example:
  ```bash
  trivy image --format json --output trivy.json IMAGE_NAME
  ```
- **Checkov:** export an IaC scan as JSON, for example:
  ```bash
  checkov -d PATH_TO_IAC -o json > checkov.json
  ```
- **AWS inventory:** an optional Python collector is provided in `tools/`. It requires `boto3` and AWS credentials configured through the normal AWS credential chain. Its API calls are read-only.

Import the generated report through the dashboard's data-source/import area. Review the results rather than treating every tool output as automatically correct; scanners can produce false positives and may miss issues.

## 🎭 Want to see it without connecting a cloud account?

Use the guided demo inside the dashboard. It creates a separate **fictional Example Company** workspace with sample assets, findings, vulnerabilities, and scan records.

Demo data is labelled as training/demo content. It is there to help you explore the interface and demonstrate the workflow — it is not real cloud inventory, live telemetry, or evidence of an actual security incident.

## ✅ Run the tests

```bash
npm test
```

Or run the test files directly:

```bash
node --test prototype.test.mjs dashboard.test.mjs
```

The automated tests cover selected application behaviour. They do not prove that every browser workflow, SMTP provider, or external cloud integration works in every environment. Real email delivery depends on your SMTP configuration and network.

## 🔐 Important security notes

A few things worth being clear about:

- **Local-first means local-first:** the dashboard stores its application data in a local SQLite database.
- **No live cloud connection by default:** project labels such as AWS, Azure, GCP, or Kubernetes do not mean that CSCC is connected to those environments.
- **No automatic remediation:** changing a finding's status or editing an asset updates local application records. It does not modify cloud resources.
- **No compliance certification:** policy and tag summaries are learning and tracking aids, not CIS, NIST, SOC 2, or other formal compliance assessments.
- **Email features need an external SMTP service:** the core local dashboard can run without email delivery, but email verification and notifications require network access and valid configuration.
- **Protect local data:** keep `.env`, SQLite database files, logs, and recovery codes out of public repositories.

## 🗺️ Project scope and future direction

CSCC is a learning and portfolio project focused on making security workflows understandable and demonstrable. Possible next steps include stronger automated test coverage, clearer scan provenance, additional report formats, and carefully scoped cloud integrations.

Any future integration should be explicitly configured and clearly distinguish live results from imported or sample data.

## 🤝 Feedback

Found a bug or have an idea? Feel free to open a GitHub issue with steps to reproduce it, the expected behaviour, and what happened instead. Please remove passwords, tokens, email app passwords, and personal data before sharing logs or screenshots.

---

**Built as a practical project to learn, experiment, and make cloud security workflows a little easier to explore.** 🔐
