# Antipastar

Antipastar (pronounced an-tee-PAS-tar), formerly Pastegate. Updating an installation
of the old name: [docs/upgrade-antipastar.md](docs/upgrade-antipastar.md).

> **Alpha version (0.3.0-alpha.1).** It works, but it is not finished.
> Things can still change before version 1.0. Make a backup before you update.

Antipastar stops people from pasting secrets into websites by accident.

Example: someone copies a password or an API key and pastes it into ChatGPT.
Antipastar sees the secret **before** it is pasted and shows a warning.
The user can cancel, or paste anyway (if you allow it).

It has two parts:

1. **A browser extension** (Chrome, Edge). It checks what you paste.
2. **A server** you run yourself. It collects the warnings and shows them in a dashboard.

Website: https://antipastar.zerotrustlab.dev

## What gets detected

100 built-in rules, for example:

- API keys and tokens (AWS, GitHub, OpenAI, Stripe, Slack, …)
- Passwords, private keys, database connection strings
- Credit card numbers, IBANs
- ID card, passport, tax and social security numbers (DE, AT, CH, EU, US, UK)

You can add your own rules in the dashboard.

## What gets sent to the server

The check happens in the browser. **The pasted text is never sent anywhere.**

Without a server (standalone, the default after installing the extension) nothing
leaves the device: no events are stored or queued.

When the extension is connected to a server, the server only gets, once per incident:

- which rule matched (for example "AWS Access Key") and how serious it is
- what happened (blocked, or pasted anyway)
- the website (for example `chatgpt.com`)
- a hash of the full URL (not the URL itself)
- a random ID for the device (not the person's name)
- a random ID for the event, so a retried upload is not counted twice

The person's name or email is sent only if your organization turns it on: in the
browser policy with `user_identity` (a fixed value per device) or `report_identity: true`
(the browser profile email), or with "Send the browser profile e-mail" when building the
extension in the dashboard. The browser policy wins over the build. It is stored encrypted. Only the security roles (itsec,
infosec) can see it, and every time they look, it is written to the audit log.

## Install the server

You need:

- a Linux server with root access and internet access
- a domain name or IP address that the users' computers can reach

Download the release package from the
[releases page](https://github.com/Bumihd/antipastar/releases). It contains the built
dashboard, so the server needs no Node.js:

```bash
curl -LO https://github.com/Bumihd/antipastar/releases/download/v<version>/antipastar-v<version>.zip
unzip antipastar-v<version>.zip
cd antipastar
sudo bash install.sh
```

A git checkout works as well. The installer then builds the dashboard itself and needs
Node.js 22.12 or newer (it installs Node.js 26 if none is found).

The installer asks for your domain and how you want HTTPS:

- your own certificate
- Let's Encrypt
- self-signed
- behind a reverse proxy or gateway that already handles HTTPS
  (for example a load balancer or Cloudflare). Antipastar itself then only serves HTTP.
  The installer also asks for the proxy's IP address, so the logs show the real user IPs.

It uses Podman or Docker if available, otherwise it installs everything directly.

**Python for the direct installation.** The backend needs Python 3.11 or newer:

- If the system has one (`python3`, `python3.13`, `python3.12` or `python3.11`, with the
  `venv` module), the installer uses it and downloads nothing.
- Otherwise (for example Ubuntu 22.04 with Python 3.10) it downloads
  [uv](https://docs.astral.sh/uv/) in a pinned version from its GitHub release, checks the
  archive against the SHA-256 values in `install.sh` and stops on a mismatch. uv then
  installs exactly the pinned Python (3.13.18) into `/opt/antipastar/python`; uv checks
  that download against its built-in checksums.
- Without access to github.com (offline or behind a strict proxy), install a newer
  Python from the distribution first and run the installer again, for example on
  Ubuntu 22.04: `sudo apt-get install python3.11 python3.11-venv`. The same applies to
  `install.sh --update`. Alternatively use the container installation.

The container installation was not tested in a real container for this release.
For production, use the direct installation: `sudo bash install.sh --runtime native`.

At the end it shows a **setup URL** and a **setup token**:

1. Open `https://<your-domain>/setup` in your browser.
2. Enter the setup token.
3. Create the admin account and the first API key.

For all installer options: `bash install.sh --help`

### Uninstall

```bash
sudo bash uninstall.sh           # removes the app, keeps the database and backups
sudo bash uninstall.sh --purge   # removes everything, including the database
```

## Install the extension

1. In the dashboard, go to **Build extension** and download the package.
   It already contains your server address and API key.
2. To test it: unzip it, open `chrome://extensions`, turn on **Developer mode**,
   click **Load unpacked** and select the folder.
3. For all company computers: roll it out with Intune or another MDM.
   The dashboard has a step-by-step guide (**MDM guide**).

Users do not have to set anything up.

Users can still adjust the extension on its settings page (right-click the icon, then
**Options**): turn the check off for a website for 1 hour or always, turn rule
categories off, warn only from a severity on, and see the last 50 warnings (time,
website, rules and decision – never the pasted text). These settings stay in the
browser. With the browser policy `enforce: true` or `allow_bypass: false` they are
locked, and a domain rule of your organisation always applies on its website.

## Roles

| Role        | What they see                                  |
|-------------|------------------------------------------------|
| itsec       | all events, API access, reports                |
| infosec     | all events, API access, reports                |
| admin       | settings, users, statistics                    |
| management  | reports only                                   |
| dataprivacy | anonymous data, compliance reports, audit log  |
| viewer      | only the devices assigned to them              |

## Known limitations

- Firefox is not supported yet.
- The extension is not in the Chrome Web Store yet.
- Updates between alpha versions are not fully tested on every setup. Make a backup first.

## Folders

```
extension/   browser extension
backend/     server (Python, FastAPI, PostgreSQL)
dashboard/   web dashboard (React)
install.sh   installer
```

## More

- [CONTRIBUTING.md](CONTRIBUTING.md): how to run it locally and run the tests
- [docs/siem/README.md](docs/siem/README.md): forward events to a SIEM (syslog for Wazuh and others, JSON Lines file, Microsoft Sentinel)
- [CHANGELOG.md](CHANGELOG.md): what changed in each version
- [SECURITY.md](SECURITY.md): how to report a security problem (please not as a public issue)

## License

Copyright 2026 [Bumihd](https://github.com/Bumihd).
Antipastar is open source under the [Apache License 2.0](LICENSE).

In short:

- You can use Antipastar for free, also in your company.
- You can change it, share it and sell it.
- If you share or sell it, you must include the [LICENSE](LICENSE) and [NOTICE](NOTICE) files,
  so the original author ([Bumihd](https://github.com/Bumihd)) stays named.

This short version is not legal advice. The [LICENSE](LICENSE) file is what counts.
