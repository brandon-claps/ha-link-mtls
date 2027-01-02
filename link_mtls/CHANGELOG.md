# Changelog

## 0.2.13

- Certificate files open faster, which should help most on phones. Their encryption is back to 2,048 rounds of
  key derivation (OpenSSL's default, and what this add-on used before 0.2.7) from 2,000,000. A copied file is
  no easier to crack, because the extra rounds never covered its integrity check, which is the quicker way to
  test a password. The 16-digit password is what protects the file: still about 30 years on one high-end
  graphics card.
- Certificates you've already issued keep working.

## 0.2.12

- Certificate passwords are 16 digits (four groups of four) instead of 12. The 0.2.7 note below was wrong: the
  slower key derivation covers the file's encryption but not its integrity check, so a copied file with a
  12-digit password could be cracked in about a day on one high-end graphics card. With 16 digits it takes about
  30 years.
- Certificates you've already issued keep working. Delete any downloaded `.p12` and `.zip` files still in Files,
  iCloud or Downloads, including from Recently Deleted.

## 0.2.11

- The expiry sensors come back within a minute after Home Assistant restarts (it used to take up to 10).
- Issuing several certificates, and Revoke all, now save everything in one write: if saving fails, nothing
  changes, instead of some devices getting a certificate and others not.
- Snoozes for certificates that no longer exist, and "home only" marks for devices removed from Home
  Assistant, are cleaned up.

## 0.2.10

- Removed settings from config.yaml that only repeated Home Assistant's defaults (no change in behaviour).

## 0.2.9

- Renamed to "Home Assistant Link mTLS Certificates".
- The example name in "Other device" is now "Work laptop".
- README rewritten as a step-by-step guide with screenshots.

## 0.2.8

- The download address on a new certificate is a link: on the phone that's showing the panel, tap it to open
  the download page in Safari, so a phone can set itself up without scanning its own screen.
- "Copy link" and "Copy password" buttons next to them.

## 0.2.7

- Certificate passwords are 12 digits (shown in groups of four), instead of 20 characters that were hard
  to type on a phone. The file's key derivation goes from 2,048 to 2,000,000 rounds, so a copy left behind
  in Files or iCloud still can't practically be cracked.
- The phone page now says to delete the downloaded files after importing.

## 0.2.6

- Revoke all offers "Restart Home Assistant now" only when Home Assistant actually uses the CA file; before
  the requirement is turned on, no restart is needed.

## 0.2.5

- Clearer message when the add-on can't check administrator rights, which usually means Home Assistant is
  still starting up.

## 0.2.4

- Questions ("Make a new CA?", turning the requirement on or off, stop listing) use a dialog inside the page
  instead of the browser's pop-up, which some browsers and app web views answer by themselves.
- Revoke all with no certificates says so plainly instead of "re-issue 0 certificate(s)".

## 0.2.3

- Fix: Copy works when Home Assistant is opened over plain http (the browser's clipboard API exists only on
  https; it now falls back to the older copy command). If copying is blocked anyway, the passphrase is
  selected so you can press ⌘C / Ctrl+C, and one click on it selects all of it.

## 0.2.2

- Fix: a form's error (for example "tick the box" after generating a passphrase) now shows right above its
  button. It used to appear only at the top of the page, out of sight, so the button seemed to do nothing.

## 0.2.1

- Fix: start through s6's `with-contenv`, so the add-on receives its Supervisor token (0.2.0 got HTTP
  401/403 from Home Assistant). The log now says whether the token is present.

## 0.2.0

- Devices list: the phones, tablets and Macs signed in to the Home Assistant app, each with its certificate
  status. Tick several to issue or renew at once; mark a device "home only"; name other devices by hand.
- CA passphrase: type one or have one generated (it must be saved before continuing), with an explanation of
  why it matters.
- Validity presets (1, 2, 3, 5 years or a number of days).
- Reminders: a notification every day from 30 days before expiry (adjustable; 90 for the CA) until renewed,
  with Snooze 1 day / 7 days in the panel. Replaces the 60/14-day reminders.
- Guards: won't turn the requirement on from the remote address; warns with no certificates yet; warns when
  the CA has under a year left.
- History of changes, with who made them.
- Phone download page leads with the Home Assistant app import, step by step.
- Uses Home Assistant's theme colours (light, dark, custom) and works on phone screens.
- Docs: what to do if the CA passphrase is lost, and how to remove mTLS completely.

## 0.1.0

- First version: create or import a CA (RSA 8192 / P-384), issue device certificates with one-time LAN
  downloads, turn on Home Assistant's client-certificate requirement, expiry reminders and sensors, Revoke all.
