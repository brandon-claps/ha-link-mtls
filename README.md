# Home Assistant Link mTLS Certificates

[![Version](https://img.shields.io/badge/version-0.2.13-blue)](link_mtls/CHANGELOG.md)
[![Home Assistant 2026.12+](https://img.shields.io/badge/Home%20Assistant-2026.12%2B-41BDF5?logo=homeassistant&logoColor=white)](https://www.home-assistant.io/)
[![Stage: experimental](https://img.shields.io/badge/stage-experimental-orange)](#status)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

A Home Assistant add-on that locks your **Home Assistant Link** remote address to the phones, tablets and
computers you choose, with **client certificates (mTLS)**. Without a certificate, the remote address shows
nothing at all, not even the login page. At home, nothing changes.

Since Home Assistant 2026.12 you can require client certificates for remote access, but setting it up by hand
means OpenSSL on a computer, copying files around, and remembering when everything expires. This add-on does
all of it from a panel in Home Assistant:

- makes your own certificate authority (CA), with its key encrypted by a passphrase only you know;
- issues one certificate per device and hands it to the phone with a **QR code** on your home network;
- turns the requirement on safely, using Home Assistant's own confirm-or-revert;
- **reminds you** inside Home Assistant before anything expires.

It automates the community [HA Link mTLS guide](https://skarvall.github.io/ha-link-mtls-guide/).

---

**Contents:**
[What you need](#what-you-need) ·
[1. Add the repository](#step-1-add-the-repository) ·
[2. Install and open](#step-2-install-and-open-the-add-on) ·
[3. Create your CA](#step-3-create-your-certificate-authority) ·
[4. Issue certificates](#step-4-issue-certificates-for-your-devices) ·
[5. Install on each phone](#step-5-install-the-certificate-on-each-phone) ·
[6. Turn it on](#step-6-turn-on-the-requirement) ·
[Reminders](#reminders-and-renewing) ·
[Lost passphrase / turning it off](#lost-the-passphrase-or-want-it-off) ·
[FAQ](#faq)

---

## What you need

- **Home Assistant 2026.12 or newer** on Home Assistant OS or Supervised (add-ons need the Supervisor).
- **Home Assistant Link** remote access set up and working.
- An **administrator** account. The panel only opens for administrators.
- About 10 minutes, at home, on your home Wi-Fi.

## Step 1: Add the repository

Click this button, and Home Assistant opens with the repository filled in:

[![Open your Home Assistant instance and show the add repository dialog with this repository URL pre-filled.](https://my.home-assistant.io/badges/supervisor_add_addon_repository.svg)](https://my.home-assistant.io/redirect/supervisor_add_addon_repository/?repository_url=https%3A%2F%2Fgithub.com%2Fbrandon-claps%2Fha-link-mtls)

Or add it by hand:

1. In Home Assistant, go to **Settings → Apps → App store**.
2. Open the **⋮** menu (top right) → **Repositories**.
3. Paste `https://github.com/brandon-claps/ha-link-mtls` and click **Add**.

## Step 2: Install and open the add-on

1. In the App store, find **Home Assistant Link mTLS Certificates** (refresh the page if it isn't there yet)
   and click **Install**. Home Assistant builds it on your machine; that takes a minute or two.
2. Click **Start**, and turn on **Show in sidebar**.
3. Open **Link Certificates** from the sidebar.

## Step 3: Create your certificate authority

The CA is what signs every device's certificate. Home Assistant will trust it, and only it, for remote
connections.

<img src="docs/images/1-create-ca.png" alt="Step 1 in the panel: choose a key type, name and validity, and type or generate a CA passphrase" width="640">

1. Leave **RSA 8192 (recommended)** selected, or pick **P-384** if Home Assistant runs on something slow like
   a Raspberry Pi (RSA 8192 can take a few minutes there).
2. **Type your own passphrase** (12+ characters), or choose **Generate one for me**.
3. **Save the passphrase in your password manager.** You need it every time you issue or renew a certificate.
   It isn't stored anywhere and nobody can recover it. (Lost it anyway? See
   [below](#lost-the-passphrase-or-want-it-off): you're never locked out.)
4. Click **Create CA**.

> Already made a CA by hand with the guide? Choose **Import an existing CA** instead, then list the device
> certificates it already signed under **Devices → List a certificate made elsewhere**. Their existing `.p12`
> files keep working.

## Step 4: Issue certificates for your devices

The **Devices** list shows every phone, tablet and Mac signed in to the Home Assistant app.

<img src="docs/images/2-devices.png" alt="The Devices list: two devices ticked, one with a certificate, one marked home only" width="640">

1. **Tick** the devices that should work away from home. For something without the app, like a laptop's
   browser, type a name under **Other device**.
2. Mark a device **Home only** if it should never work away from home (a child's phone, say). It keeps
   working on your home Wi-Fi.
3. Choose how long the certificates last (1, 2, 3 or 5 years), type your **CA passphrase**, and click
   **Issue**.

For each device, the panel then shows a **password (shown once)** and a **QR code**:

<img src="docs/images/3-certificate-issued.png" alt="A new certificate: a 16-digit password with Copy password, a QR code, and a tappable download link with Copy link" width="640">

Keep this window open until the device has its certificate. The password is 16 digits; you'll type it once on
the device and can forget it after.

## Step 5: Install the certificate on each phone

Do this at home, on your Wi-Fi. The download link only works on your home network, for 15 minutes, once.

**1. Open the download page.** Scan the QR code with the phone's camera. If you're using the panel on that same
phone, tap the link under the QR code instead (or use **Copy link** and paste it into Safari).

<img src="docs/images/4a-phone-download-page.png" alt="The download page on an iPhone, with a Download for the Home Assistant app button" width="300">

**2. Download it.** Tap **Download for the Home Assistant app**, then **Download**.

**3. Unzip it.** Open the **Files** app → **Downloads** and tap the `.zip`. The `.p12` appears next to it.

<img src="docs/images/4b-files-unzipped.png" alt="Files app, Downloads folder: the .p12 next to the .zip after unzipping" width="300">

> Why a zip? Safari won't save a `.p12` to Files: it always tries to install it as a Settings profile, which
> the Home Assistant app can't use. A zip lands in Files like any other download.

**4. Import it into the Home Assistant app.** In the app: **Settings → Companion app → your server → Client
Certificate → Import**. Choose the `.p12` and type the 16-digit password (or paste it, if you used **Copy
password**).

**5. Clean up.** Back in **Files → Downloads**, delete the `.zip` and the `.p12`. The app keeps its own copy.

Other devices:

- **Safari** (only if you also use Home Assistant in a browser): on the download page, tap **Install for
  Safari**, then **Settings → Profile Downloaded → Install**. "Not Signed" is normal.
- **Mac browsers**: open the link on the Mac and double-click the `.p12` to add it to Keychain Access.
- **Apple Watch** uses the iPhone app's certificate; nothing to do.

## Step 6: Turn on the requirement

Once your devices have their certificates, scroll to **Require certificates for remote access**. Do this on
your **local** address; the panel refuses if it looks like you're using the remote one.

<img src="docs/images/5-require.png" alt="Require certificates for remote access: currently off, with a button to turn it on" width="640">

1. Click **Require client certificates for remote access**. Home Assistant restarts (about a minute) with the
   new setting on trial.
2. Come back to the panel and click **Confirm** within 5 minutes. If you don't, Home Assistant switches back by
   itself. That's its own safety net.
3. **Test on mobile data** (Wi-Fi off). A device with a certificate connects as usual. One without gets
   "connection closed" on the remote address.

That's it.

## Reminders and renewing

- **Where:** the **Notifications** bell in Home Assistant's sidebar. A device's reminder starts 30 days before
  its certificate expires (adjustable under **Devices → Reminders**) and comes back every day after 9 AM until
  you renew. The CA's starts 90 days ahead.
- **Snooze** a reminder for 1 or 7 days next to the device in the panel.
- **Renew:** tick the device and click **Issue** again, then import the new certificate the same way. The old one
  keeps working until it expires, and the reminder clears itself.
- **Sensors:** each certificate also gets a timestamp sensor, such as `sensor.link_mtls_kitchen_ipad_expires`,
  for dashboards or your own automations.

These are Home Assistant notifications, not phone push notifications: you see them when you open Home Assistant.

## A lost or stolen device: Revoke all

Home Assistant can't block a single certificate. **Revoke all** makes a new CA and issues new certificates for
the devices you keep. After you restart Home Assistant, every old certificate stops working remotely. Import
the new ones at home.

(**Stop listing** only removes a device from the list and its reminders. It doesn't block it.)

## Lost the passphrase, or want it off

You never need the passphrase to switch the protection off. Do this on your **local** address (for example
`http://homeassistant.local:8123`), which never asks for a certificate.

- **Keep using certificates, with a new passphrase:** panel → **Revoke all**, leave the current passphrase
  empty, choose a new one, restart, and re-import on each device.
- **Turn it off:** panel → **Turn the requirement off** → confirm after the restart. Or, without the add-on:
  **Settings → System → Network → SSL/TLS**, turn off "Require client certificates for remote access", clear
  "SSL peer certificate path", save, and confirm within 5 minutes.
- **Remove everything:** after turning it off, uninstall the add-on, delete `/config/mtls/ca.crt`, and remove
  the certificate from the Home Assistant app on each device.

Full steps: [DOCS.md → Lost the passphrase, or removing mTLS](link_mtls/DOCS.md#lost-the-passphrase-or-removing-mtls).

## FAQ

**Does this change anything at home?**
No. Your local address (like `http://homeassistant.local:8123`) never asks for a certificate. Only the Home
Assistant Link remote address does.

**Does it protect other ways into my Home Assistant?**
No. It covers Home Assistant Link. If you also expose Home Assistant another way (a reverse proxy, a forwarded
router port), that route isn't protected by this.

**Where's the CA's private key?**
In the add-on's own storage, encrypted with your passphrase (Argon2id + AES-256-GCM). It's in your Home
Assistant backups, but only in that encrypted form. Device keys and `.p12` files are never written to disk, and
the 16-digit passwords are shown once and never stored.

**Can someone on my Wi-Fi grab a certificate?**
Only in the 15 minutes after you issue it, only once, and they'd still need the password shown on your screen.
The download server refuses anything that doesn't come from your local network, including requests through Home
Assistant Link.

**Is a 16-digit password enough?**
It only protects the downloaded file. Trying every 16-digit password takes one high-end graphics card (an RTX
4090) about 30 years. Delete the files from Files after importing anyway. Versions 0.2.7 to 0.2.11 used 12
digits, which takes about a day, so delete any files left over from those.

## Status

**Experimental.** Tested on a real Home Assistant 2026.12 (install, CA, issuing, the requirement, expiry sensors) and
an iPhone import into the Home Assistant app, plus 102 automated tests. Issues and feedback welcome.

## How it works

| | |
|---|---|
| CA | RSA 8192 (default) or P-384, written to `/config/mtls/ca.crt`. Or import one you made by hand. |
| Device certificates | `CN=<name>`, `extendedKeyUsage=clientAuth`, default 2 years, same key type as the CA. Delivered as a password-protected `.p12` (and a zip for the Home Assistant app). |
| Hand-over | QR code + link served only on the home network, 15 minutes, each format once. |
| Home Assistant settings | Sets "SSL peer certificate path" and "Require client certificates for remote access" through Home Assistant's own `http/config` API, with its 5-minute confirm-or-revert. |
| Guards | Refuses to turn the requirement on from the remote address; won't replace a CA Home Assistant is using; warns when the CA has under a year left; keeps a history of changes. |

The security design and the reasoning behind each choice: [docs/design.md](docs/design.md).

## Development

```bash
uv venv --python 3.14 .venv
uv pip install --python .venv/bin/python cryptography==47.0.0 aiohttp==3.13.5 qrcode==8.2 pytest pytest-aiohttp
.venv/bin/python -m pytest
./dev/run.sh    # then open http://127.0.0.1:8180/ingress/
```

`dev/run.sh` runs the add-on against a mock Supervisor with sample devices. The versions match the Alpine 3.24
packages the image installs.

```
repository.yaml          add-on repository manifest
link_mtls/               the add-on
  config.yaml            add-on manifest (permissions, ports, ingress)
  Dockerfile             Alpine base + python3, py3-aiohttp, py3-cryptography, py3-qrcode
  DOCS.md                user documentation shown in Home Assistant
  app/link_mtls/         the Python service and the panel (web/)
tests/                   pytest suite (crypto, key store, downloads, panel API, reminders)
dev/                     run it on a laptop against a mock Supervisor
docs/                    design notes and README screenshots
```

## License

MIT. See [LICENSE](LICENSE).
