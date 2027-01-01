# Home Assistant Link mTLS Certificates: design and security decisions

Status: decided 2026-12-16, before building. This is the spec the code follows; change this file first if a
decision changes.

## Intent

Home Assistant 2026.12 can require a client certificate on remote access through Home Assistant Link
(Nabu Casa). Setting it up by hand means running OpenSSL on a computer, copying files into HA and clicking
through settings, as in <https://skarvall.github.io/ha-link-mtls-guide/> (the reference for every
parameter below). This add-on ("app") does the same from inside Home Assistant: one panel to make a CA, issue
a certificate per device, hand it to the phone, turn the requirement on, and remind before anything expires.

### Goals
1. Create a private CA: RSA 8192 (default) or P-384. Write the public CA certificate to `/config/mtls/ca.crt`.
2. Issue one client certificate per device (name, validity, `extendedKeyUsage=clientAuth`) as a
   password-protected `.p12`, handed over once on the home network (QR code / link). The password is
   generated, shown once, never stored.
3. List issued certificates with expiry dates; remind daily from 30 days ahead, inside Home Assistant, with
   snooze (revised 2026-12-16; originally 60 and 14 days).
4. "Revoke all": new CA, re-issue for the devices kept.
5. Turn on "SSL peer certificate path" and "Require client certificates for remote access", using HA's
   supported API, with HA's own 5-minute confirm-or-revert.
6. Import an existing CA (for example one made with the guide) instead of starting fresh, and register
   certificates issued outside the add-on so they're listed and reminded too.

### Non-goals
- Revoking a single certificate. HA can't (no CRL/OCSP support on the peer-certificate check), so the add-on
  doesn't pretend to.
- Serving HA itself over HTTPS, or anything about the local address: local access stays certificate-free.
- P-256, ML-DSA: the guide advises away from P-256, and Apple devices can't use ML-DSA yet.
- Legacy (3DES/SHA1) `.p12` files for iOS 17 / macOS 14 and older. Can be added later as an option.
- Android/Windows specifics beyond "download the .p12": untested by the guide.

### Anti-goals (it fails even if it "works")
- A `.p12` or private key ever reachable through the Link remote URL.
- The CA private key readable from a backup without the passphrase.
- Locking the owner out of their own HA (the settings change must keep HA's automatic revert).
- Two sets of reminders (the live HA already has a hand-made set; see "Migration").

## Approaches considered

| | Add-on (chosen) | HACS custom integration | Use m3yuval/client-certificates-ha |
|---|---|---|---|
| Where code runs | Own container | Inside HA Core | Own container |
| `.p12` download path | Own host port, never relayed by Link | HA's HTTP server, which *is* what Link relays; must trust a per-request "is this a cloud connection" check | Its own UI |
| Key types | Any | Any | P-256 only (hard-coded) |
| UI | Ingress panel (HA sidebar) | Config/options flow or a custom panel | Ingress panel |
| Heavy work (RSA 8192 keygen, up to minutes on a Pi) | Off Core | In Core's executor | Off Core |
| Reminders / sensors | Via Core API | Native entities and repairs | Its own |

The add-on wins on the one property that matters most: the download channel is separated from Link by
construction, not by a check that could be wrong. The integration's advantages (native entities, repairs)
are approximated by posting sensor states and persistent notifications through the Core API. The existing
add-on is P-256-only, has no license (so it can't be forked or adapted), and calls itself a proof of concept.

## Security decisions

### S1. Where the CA private key lives
**On the HA box, in the add-on's `/data`, encrypted with a passphrase only the user knows.**
- Format: PKCS#8 DER of the key, encrypted with AES-256-GCM under a key derived by Argon2id
  (64 MiB memory, 3 iterations, 4 lanes, 16-byte random salt). Parameters are stored next to the ciphertext
  so they can be raised later. The GCM associated data binds the ciphertext to the CA certificate's
  SHA-256 fingerprint, so a key blob can't be swapped under another CA.
- Passphrase: at least 12 characters. Asked for every signing operation (issue, revoke-all), never stored,
  never logged, held in memory only for that operation. There is no "unlock for a while".
- Backups: `/data` is in every HA backup, including Nabu Casa cloud backups. That's deliberate: it's how the
  CA survives a reinstall. What a backup holds is ciphertext, and cloud backups are encrypted again with the
  backup encryption key. Losing the passphrase means a new CA (Revoke all), not a lost house.
- Rejected: keeping the key off the box (CSR signing on another computer) defeats "all from inside HA";
  excluding the key from backups means a restore silently loses the CA.

### S2. Device private keys and `.p12` files
- Generated in the add-on, same key type as the CA (the guide: use one key type for both).
- Never written to disk. The `.p12` (and its zip) live in memory until downloaded or expired, then are
  dropped. An add-on restart drops all pending downloads; the fix is to issue again.
- `.p12` encryption: PBES2 / PBKDF2-HMAC-SHA256 / AES-256-CBC for key and certificate, HMAC-SHA256 MAC:
  what OpenSSL 3 does by default and what the guide tested on iOS 18+, but with 2,000,000 KDF rounds for
  the encryption instead of OpenSSL's 2,048. The MAC stays at 2,048 rounds: `cryptography` has no setting for it.
  The MAC alone is enough to test a password, so the extra rounds don't slow down guessing. About 0.2 s per file
  to make or open; iOS 26 installs it (tested in the Simulator).
- Friendly name = the device label, as with `openssl pkcs12 -name`.
- Password: 16 random digits (about 53 bits), easy to type on a phone; shown once in the panel in groups of
  four (the spaces aren't part of it). The length is what protects a copy of the file left behind (Files'
  Downloads folder usually syncs to iCloud): at 2,048 MAC rounds, one RTX 4090 (about 22 billion SHA-256 a
  second) tries roughly 10 million passwords a second, so trying them all takes about 30 years. Generated with
  `secrets`, never stored or logged. The phone page says to delete the downloaded files after importing.
  (0.2.7 changed it from 20 characters, which were hard to type, to 12 digits. That overlooked the MAC: 12 digits
  take about a day, not a year.)
- Rejected: making the file with the `openssl` command, whose `-iter` also raises the MAC rounds. It adds a
  dependency, and a high MAC round count hasn't been tested on iOS; longer passwords need neither.
- A bare `.p12` can't be offered to the app: iOS Safari recognises PKCS#12 by its contents and always opens it
  as a configuration profile (tested: `application/x-pkcs12`, `application/octet-stream`, and a `.pfx` name).
  Only a zip lands in Files.

### S3. `.p12` downloads work only on the local network
- Downloads are served by a second web server in the add-on on its own host port (default 8765), not
  through ingress. Link only relays Home Assistant's own port, so this port is unreachable through the remote
  URL by construction. Ingress (the panel) does go through Link, so the panel never serves key material: it
  shows a QR code and a LAN link instead.
- Defence in depth on that port:
  - Only private source addresses are served (RFC 1918, loopback, link-local, IPv6 ULA); anything else gets
    403. This catches a router port-forward someone adds later, unless the router also rewrites the source
    address, so it's a best-effort layer: the token is the real protection. Addresses on Home Assistant's
    internal Docker network (172.30.32.0/23) are refused too: a request "from" there was relayed by Docker or
    another add-on, so its origin is unknown.
  - Requests carrying `Forwarded` / `X-Forwarded-For` / `Via` are refused (a proxy in front means it's no
    longer a direct LAN request).
  - Each download link is a 256-bit random token, valid 15 minutes, and each format (profile `.p12`, zip for
    the HA app) can be fetched once. Tokens are kept only as SHA-256 hashes. `Cache-Control: no-store`.
  - The admin can cancel a pending download from the panel. Expired downloads are dropped from memory within
    a minute.
  - Only GET is answered (no HEAD): a link checker's HEAD request must not use up a one-time download.
- Plain HTTP on the LAN is accepted: the `.p12` is encrypted and its password never crosses this channel.
  Self-signed HTTPS would only add a warning the user learns to click through.

### S4. The panel
- Ingress only, admin-only (`panel_admin: true`). The server accepts panel requests only from the Supervisor
  ingress proxy (172.30.32.2), as HA's docs require, and checks on every request (reads included) that the
  ingress user (`X-Remote-User-Id`) is a Home Assistant administrator, via `config/auth/list`. If it can't
  check, it refuses.
- Job results that hold passwords are handed out once; the panel remembers a running job across a reload
  (sessionStorage holds only the job id), and uncollected results are dropped after 15 minutes.
- Listing a certificate made elsewhere takes only its public `.crt`: no private key or `.p12` is ever uploaded
  through the panel (which can be reached through Link).
- State-changing requests must be `POST` with `Content-Type: application/json`, which a cross-site form can't
  send. Strict CSP (`default-src 'self'`), no inline script, no third-party assets, no outbound calls.

### S5. Permissions requested
- `homeassistant_config` read-write, mounted at `/homeassistant`: only to write `/config/mtls/ca.crt` (the
  path the guide and HA's settings use). This is broad; `/ssl` was considered but the guide's path wins, and
  the add-on touches nothing else there.
- `homeassistant_api`: notifications, sensor states, restart, and the `http/config` WebSocket commands.
- `hassio_api` with the `default` role: only `/network/info` (the LAN address for the QR code) and
  `/addons/self/info`.
- No host network, no privileges, AppArmor on (default profile).

### S6. Turning the requirement on
HA 2026.12 exposes admin-only WebSocket commands (read from core source, tag 2026.12.2,
`homeassistant/components/http/websocket_api.py`): `http/config`, `http/config/configure`,
`http/config/promote`. The add-on:
1. writes `ca.crt`, reads `http/config`, copies the `stable` config, sets `ssl_peer_certificate:
   /config/mtls/ca.crt` and `ssl_peer_certificate_remote: true`, and sends `http/config/configure` (HA checks
   the file, stores it as *pending* and restarts);
2. after the restart, the panel shows "Confirm" with the 5-minute deadline (`revert_at`); confirming sends
   `http/config/promote`. If nobody confirms, HA reverts by itself.
The add-on never promotes on its own: a human confirming in a working HA is the point of the trial.
If the WebSocket call is refused (for example if the Supervisor's token isn't admin), the panel falls back to
step-by-step instructions and a link to Settings → System → Network.

### S7. Revoke all
New CA (new passphrase allowed), choose which devices to keep, issue new certificates for them (each gets its
own download and password), write the new `ca.crt` and restart HA. Everything is checked and built in memory
first; only then are the old devices retired and the new CA and `ca.crt` written, so a failure halfway
changes nothing. Old certificates stop working at that
restart. The old CA key is deleted; its certificate fingerprint is kept in history. A "no
certificate" device is just one that isn't issued one: devices without a certificate are not the add-on's concern.

### S8. Never replace a CA Home Assistant is using
`/config/mtls/ca.crt` is also the guide's path, so it may already hold a hand-made CA. Creating or importing
a *different* CA is refused while Home Assistant's "SSL peer certificate path" points at that file (or when
the add-on can't tell): replacing it would lock every existing device out at the next restart. Importing that
same CA is the way forward. A file Home Assistant isn't using is kept as `ca.crt.replaced-<time>` and
replaced. The add-on writes `ca.crt` only when a CA is created or imported, when the requirement is turned
on, and during Revoke all, never just because it started. Turning the requirement off also clears the path
if it's the add-on's, so a self-served HTTPS address stops asking for certificates.

## Reminders
- Checked at start, every 10 minutes and after every change. Days left = whole days until `notAfter`.
- From **30 days** before a device certificate expires (adjustable in the panel, 7–120), and from 90 days
  for the CA (a new CA means re-issuing every device), a persistent notification inside Home Assistant,
  re-created **once a day** until the certificate is renewed, removed or expires. After expiry, one daily
  "has expired" notice continues until the certificate is renewed or removed from the list.
- Persistent notifications can't carry buttons, so **Snooze (1 day / 7 days)** lives in the panel; the
  notification links there. Snoozing also dismisses the open notification. Renewing (a new certificate for
  the same device) dismisses it for good.
- No phone push: reminders stay inside Home Assistant, where the fix is.
- Sensor states: `sensor.link_mtls_ca_expires` and `sensor.link_mtls_<device>_expires`
  (`device_class: timestamp`), re-posted every 10 minutes. API-posted states don't survive a Core restart, so
  every minute the add-on also checks that one of them still exists and re-posts them all if not. A renewed
  certificate keeps the same sensor.
- Batches are all-or-nothing: issuing several certificates, and Revoke all, record everything in one state
  write (`State.batch()`); if that write fails, the in-memory state goes back and no download is offered.
- Stale records are cleaned up: snoozes for certificates no longer active (on each check), and "home only"
  marks for Home Assistant app devices that no longer exist (when the device list is read and isn't empty).

## Devices and issuing
- The Devices section lists the phones/tablets/Macs registered through the Home Assistant app
  (`mobile_app` config entries → device registry), merged with the certificates. Each row shows one of:
  has a certificate (with expiry), no certificate, or **home only** (deliberately none, e.g. a child's phone;
  set by the user, stored in state). Certificates not linked to an app device show as "other" rows
  (a laptop browser, or a certificate made before the import). Linking is by the HA device id recorded at
  issue time, or by an exact (case-insensitive) name match for imported ones.
- Home Assistant doesn't record which certificate a remote connection used, so "connected" can only mean
  "registered with the HA app". The panel says so.
- Tick devices and **Issue for selected**: one passphrase, one validity choice (1, 2 (default), 3 or 5 years,
  or a number of days), one result dialog with a password and QR code per device. Ticking a device that
  already has a certificate **renews** it: a new certificate replaces it in the list; the old one keeps
  working until it expires or Revoke all (HA can't block it).
- If reading the app devices fails (the add-on's token may lack the rights), the panel falls back to a
  typed device name.

## Handing a certificate to a phone
- Always the QR code / one-time LAN link from S3. No "request from the phone" flow: the CA passphrase stays
  with the admin, and anyone's phone (admin or not) can scan the code.
- The phone page leads with the Home Assistant app, because iOS doesn't let third-party apps use
  certificates installed through Settings: download the zip → unzip in Files → in the app, Settings →
  Companion app → server → Client Certificate → Import → type the password. Installing the profile for
  Safari is a second, optional button.

## CA passphrase
- When creating, importing or revoking, the user can type a passphrase or have the panel generate one
  (24 characters from 55 symbols, about 139 bits, made in the browser with `crypto.getRandomValues`). A generated one is
  shown with a Copy button, and the form won't submit until "I saved it in my password manager" is ticked.
- The panel explains why: it's needed to issue or renew any certificate; it's stored nowhere; the CA key in
  backups is useless without it; losing it means Revoke all and re-importing on every device. Device
  passwords are different: needed once while importing, nothing to save.

## Guards and housekeeping
- **Lockout guard**: turning the requirement on is refused when the panel is being used through what looks
  like a remote address (the browser's host isn't a private IP, `.local`, `homeassistant`, or a name the
  user confirms is local; and the server also refuses when Home Assistant reports a public client address in
  `X-Forwarded-For`). It asks for an explicit confirmation when no device has a certificate yet.
- **CA expiry**: device certificates are cut short at the CA's expiry. The panel warns when the CA has
  under a year left and says what renewing it involves (Revoke all, re-import on every device).
- **History**: issue, renew, list, stop listing, CA create/import, Revoke all, requirement on/off/confirm,
  snooze, with the time and the Home Assistant user's name. Kept in state, last 200 entries.
- **Uninstalling**: removing the add-on leaves the requirement on and certificates keep working, but nothing
  can issue or renew them. The panel and DOCS say to turn the requirement off first (or keep the add-on).

## Look and feel
- The panel takes Home Assistant's current theme (light, dark or custom) by reading the theme variables on
  Home Assistant's own page: the ingress iframe is on the same address, so this is a read of the parent
  page's computed style, with Home Assistant's default colours as the fallback.
- Phone first: under 600 px wide the device table becomes one card per device, inputs use 16 px text (so
  iOS doesn't zoom), and tap targets are at least 44 px. The result dialog slides up from the bottom.

## Certificate profile (matches the guide)
- CA: subject `CN=<name>` (default "Home Assistant Link CA"); `basicConstraints=critical,CA:TRUE`;
  `keyUsage=critical,keyCertSign,cRLSign`; SKI; validity 1825 days (configurable).
- Device: subject `CN=<label>`; `basicConstraints=CA:FALSE`; `keyUsage=critical,digitalSignature`;
  `extendedKeyUsage=clientAuth`; SKI + AKI; validity 730 days (configurable, never past the CA's expiry).
- Random 159-bit serials. SHA-384 signatures for both key types (the CNSA pairing for P-384). The guide's
  OpenSSL defaults produced SHA-256; SHA-384 is supported by iOS, macOS and OpenSSL, and the iPhone test
  confirms it. If an Apple device ever refuses it, SHA-256 is the fallback.

## Left to the builder
UI layout, exact wording, file/module structure, the test suite.
