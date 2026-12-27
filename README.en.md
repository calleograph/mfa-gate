<div align="center">

# MFA Gate

### Second factor and secure remote access — on your own server

[![CI](https://github.com/calleograph/mfa-gate/actions/workflows/ci.yml/badge.svg)](https://github.com/calleograph/mfa-gate/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/calleograph/mfa-gate)](https://github.com/calleograph/mfa-gate/releases)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

<img src="docs/images/overview-light.png" alt="MFA Gate admin panel: system state, sign-ins, sign-in problems" width="900">

[Русский](README.md) · [Documentation (Russian)](wiki/Home.md) · [Releases](https://github.com/calleograph/mfa-gate/releases)

</div>

---

## What is MFA Gate

MFA Gate protects your organization's remote access with a second factor: VPN, servers, internal sites and remote desktops. Employees use their usual domain password and then confirm the sign-in on their phone, with a security key or with a code. A leaked password is no longer enough.

Internal sites (webmail, wiki, business apps, device admin pages) can be opened from the internet without VPN: the built-in web gateway lets people in only after two-factor sign-in and shows each employee a catalogue of the services their groups allow.

It installs with one command on your server and works with your Active Directory. Passwords, keys, logs and employee data stay inside your organization: there is no cloud intermediary, and the project's developers never receive your data. A push notification carries only a "new request" signal. External services (push, messengers, SMS, mail) are used only if you turn them on.

## Features

| Feature | Details |
| --- | --- |
| **Web gateway, no VPN** | internal sites from the internet after two-factor sign-in, automatic certificates, access by directory group, "My services" catalogue |
| **Desktop and terminal in the browser** | Windows over RDP and Linux over SSH, nothing to install on the employee's computer |
| **Single sign-on** | OpenID Connect and SAML 2.0 |
| **VPN over RADIUS** | MikroTik, Cisco ASA, FortiGate, pfSense, OpenVPN, Windows NPS and any RADIUS PAP gateway; group-based gateway permissions; BlastRADIUS protection |
| **Built-in VPN** | own gateway and apps for Windows, macOS, Linux and Android |
| **Servers** | SSH, `sudo`, `su`, console, graphical and xrdp sign-in on Linux (`.deb`, `.rpm`, x86_64, arm64); Windows Remote Desktop |
| **LDAP apps and other RADIUS** | an LDAP proxy that adds the second factor; the password can be checked by your NPS or another RADIUS server |
| **Factors** | Android app with hardware-backed signatures and number matching, FIDO2 keys, Windows Hello, Touch ID, TOTP and hardware tokens, Telegram, MAX, SMS through your gateway, backup codes |
| **Policies** | by resource, group, network, days and hours, allowed methods |
| **Directory** | several controllers, LDAPS/StartTLS, nested groups, scheduled sync, domain password change and reset in the portal |
| **Administration** | sign-in history with the reason for every rejection, audit log, custom roles scoped by group, branding, email and messenger alerts, Syslog (JSON/CEF), Prometheus metrics |
| **Operations** | one-command install, updates with automatic rollback, backups, two-server setup, emergency access, REST API with OpenAPI |

## Installation

Ubuntu 22.04+ or Debian 12, 1 vCPU, 1 GB RAM, 5 GB disk. The installer sets up Docker itself.

```bash
curl -fsSL https://raw.githubusercontent.com/calleograph/mfa-gate/main/install.sh | sudo bash
```

The installer prints the admin panel address and a one-time password. Keep a copy of `deploy/data/secrets/master.key` away from the server: backups cannot be restored without it. Update with `sudo mfagatectl update` — a database backup is taken first and a failed update rolls back automatically.

## Android app

**MFA Gate Authenticator**, Android 8.0+, on the [Releases](https://github.com/calleograph/mfa-gate/releases) page. `gms` — phones with Google services; `foss` — phones without them, with its own connection to the server for instant requests.

## What is tested

Every change runs unit tests, tests against a real OpenLDAP and a full Docker end-to-end stack: installation, RADIUS sign-in, web gateway, portal, LDAP proxy, two nodes, backup, update and rollback. Verified on real systems: VPN sign-in through MikroTik (RouterOS 7.25.3), Active Directory with a single domain controller, server sign-in on Debian, Ubuntu, Rocky, Fedora, ALT, Astra Linux and Windows 11 (real Linux login screens not checked). Not yet verified: real Exchange and Windows RDP through the browser, a physical USB key, a real SMS provider, two physical servers, real Telegram and MAX bots, gateways of other vendors, Firebase delivery. Details: [docs/testing.md](docs/testing.md).

## License

[Apache License 2.0](LICENSE) — free to use, modify and embed, including commercially. Security reports: [SECURITY.md](SECURITY.md). Contributing: [CONTRIBUTING.md](CONTRIBUTING.md).
