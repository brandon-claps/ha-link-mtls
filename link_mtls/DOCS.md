# Home Assistant Link mTLS Certificates

Since Home Assistant 2026.12 you can require a **client certificate** on remote access through Home Assistant
Link: without one, the remote address shows nothing at all, not even the login page. This add-on does the whole
setup from the Home Assistant sidebar. The local address at home never needs a certificate.

It follows the community [HA Link mTLS guide](https://skarvall.github.io/ha-link-mtls-guide/), with its key
types, certificate profile and `.p12` format.

## Setting it up

1. **Make a CA.** Open **Link Certificates** in the sidebar. Choose RSA 8192 (recommended) or P-384. Type a
   passphrase of 12 or more characters, or tick **Generate one for me**. Save it in your password manager: you
   need it every time you issue or renew a certificate, it isn't stored anywhere, and nobody can recover it.
   (If it's ever lost, see [Lost the passphrase, or removing mTLS](#lost-the-passphrase-or-removing-mtls).)
   RSA 8192 can take a few minutes on a Raspberry Pi.
   - Already made a CA by hand with the guide? Choose **Import an existing CA** and give its `ca.crt`, its
     `ca.key` and that key's passphrase. Then add the device certificates it already signed under **Devices →
     List a certificate made elsewhere**, using their `.crt` files (never their `.key` or `.p12`). Their
     existing `.p12` files keep working.
   - If Home Assistant already trusts a hand-made CA at `/config/mtls/ca.crt`, the add-on won't replace it
     with a new one (that would lock your devices out). Import that CA instead.
2. **Issue a certificate per device.** The Devices list shows the phones, tablets and Macs signed in to the Home
   Assistant app. Tick the ones that should work away from home (or type the name of another device, such as a
   laptop), choose how long the certificates last (1, 2, 3 or 5 years), type the CA passphrase, and click
   **Issue**. Mark a device **Home only** if it should never work away from home; it stays usable at home.

   For each device the panel shows a password **once** and a QR code. On your home Wi-Fi, scan the QR code with
   that device's camera, or, if you're using the panel on that same phone, tap the link under the code; a page
   opens in Safari:
   - **Home Assistant app** (needed on every iPhone, iPad and Mac that uses the app): tap **Download for the Home
     Assistant app**, open Files → Downloads and tap the zip to unzip it, then in the app go to Settings →
     Companion app → your server → Client Certificate → Import, pick the `.p12` and type the password. A
     certificate installed in iOS Settings isn't enough for the app: iOS doesn't share those with other apps.
   - **Safari** (optional, only if you use Home Assistant in a browser): tap **Install for Safari**, then
     Settings → Profile Downloaded → Install. "Not Signed" is expected.
   - **Mac browsers**: open the link on the Mac and double-click the `.p12` to add it to Keychain Access.

   Each download link works only on your home network, for 15 minutes, and each button works once. If the time
   runs out, issue the certificate again.
3. **Turn the requirement on.** Do this on your **local** address; the panel refuses if it looks like you're
   using the remote one. Click **Require client certificates for
   remote access**. Home Assistant restarts (about a minute) with the new setting on trial. Come back to the
   panel and click **Confirm** within 5 minutes; otherwise Home Assistant switches back by itself. That's
   Home Assistant's own safety net.
4. **Test on mobile data.** Without a certificate the remote address should show "connection closed". With
   one, it asks for the certificate, then shows the login page.

## Reminders and renewing

Starting 30 days before a certificate expires (change it under **Devices → Reminders**), Home Assistant shows a
notification every day, after 9 AM, until you renew it. For the CA, reminders start 90 days ahead. To pause one,
use **Snooze 1 day** or **Snooze 7 days** next to the device in the panel (notifications in Home Assistant can't
have buttons of their own).

To renew, tick the device and click **Issue** again: it gets a new certificate, to import the same way. The old
one keeps working until it expires.

There's also a sensor per certificate, such as `sensor.link_mtls_kitchen_ipad_expires` (a timestamp), for
dashboards or your own automations. A renewed certificate keeps the same sensor.

A certificate can't outlast the CA. When the CA has less than a year left, the panel says so: plan a **Revoke
all** before that date.

## A lost or stolen device: Revoke all

Home Assistant can't block a single certificate. **Revoke all** makes a new CA, issues new certificates for the
devices you keep (each with its own password and QR code), and writes the new CA to Home Assistant. Save the
passwords, then click **Restart Home Assistant now**: from then on, every old certificate is refused remotely.
Import the new ones at home.

**Stop listing** only removes a device from the list and its reminders. It does **not** block the device.

## Where things are kept, and what's in your backups

- The CA's public certificate is written to `/config/mtls/ca.crt`. That's the "SSL peer certificate path"
  Home Assistant uses.
- The CA's **private key** is stored in the add-on's own data, encrypted with your passphrase (Argon2id +
  AES-256-GCM). It is included in Home Assistant backups, including Home Assistant Cloud backups, but only in
  encrypted form: without the passphrase it's useless. If you lose the passphrase, see below.
- Device private keys and `.p12` files are never written to disk. They exist in memory until they're downloaded
  or the link expires. Passwords are shown once and never stored.

## Lost the passphrase, or removing mTLS

None of this needs the CA passphrase. Do it on your **local** address (for example
`http://homeassistant.local:8123`), which never asks for a certificate.

**Lost the passphrase, but want to keep using certificates:** in the panel, open **Revoke all**, leave
**Current CA passphrase** empty, and choose a new one. It makes a new CA and new certificates for the devices you
keep. Restart Home Assistant and import the new certificates on each device at home. Until the restart, the old
certificates keep working.

**Turn the protection off** (with or without the passphrase):
1. In the panel, click **Turn the requirement off**. Home Assistant restarts; come back and click **Confirm**
   within 5 minutes, or it switches back by itself.
   - Without the add-on: go to **Settings → System → Network**, HTTP server → **SSL/TLS**. Turn off **Require
     client certificates for remote access**, clear **SSL peer certificate path**, save, and confirm after the
     restart.
2. Check on mobile data: the remote address shows the login page again, without asking for a certificate.

**Remove it completely** (after turning it off):
1. Uninstall the add-on. Its data, including the encrypted CA key, goes with it. Older backups still hold the
   encrypted key, which is useless without the passphrase.
2. Delete `/config/mtls/ca.crt` (Samba share, File editor or Studio Code Server).
3. On each device, remove the certificate:
   - iPhone and iPad profile: **Settings → General → VPN & Device Management**, choose the profile, **Remove
     Profile**.
   - Home Assistant app: Settings → Companion app → your server → Client Certificate. Leaving it there is
     harmless once the requirement is off.
   - Mac: in Keychain Access, delete the certificate and its key.
4. Remove any reminders you made yourself. The add-on's own notifications and sensors stop when it's removed.

**Before uninstalling the add-on while keeping the requirement on:** certificates keep working without it, but
nothing can renew them, and each device is locked out remotely when its certificate expires. Turn the
requirement off first, or keep the add-on.

If Home Assistant serves HTTPS itself (its own SSL certificate, not a proxy add-on), the local address also asks
for a certificate while the requirement is on. Then make these changes from a device that still has a working
certificate.

## Configuration

| Option | What it does |
|---|---|
| `download_host` | Optional. The address phones use to reach Home Assistant at home, for the QR code. Leave empty to use the host's own LAN address. |
| `log_level` | How much goes in the log. Passwords, passphrases and keys are never logged. |

**Network:** port **8765** serves the one-time downloads, on your home network only. **Never forward it on your
router.** Downloads also refuse any address that isn't private and anything coming through a proxy. Turn the
port off (clear it) to disable QR-code downloads.

## Limits

- Requires Home Assistant 2026.12 or newer, with Home Assistant Link for remote access.
- `.p12` files use OpenSSL 3's modern format (AES-256). iOS 17 / macOS 14 and older can't open them.
- Android and Windows aren't tested.
- Apple Watch uses the iPhone app's certificate. Widgets, complications and notification images may not load
  away from home (an Apple limitation with client certificates).
- If Home Assistant itself serves HTTPS (its own SSL certificate), the local address will ask for a certificate
  too once the requirement is on. A proxy such as the NGINX add-on doesn't count.
