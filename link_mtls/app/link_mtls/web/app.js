"use strict";

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];
let status = null;
let revertTimer = null;

// Home Assistant's theme -------------------------------------------------------------------
// The panel is an ingress iframe on Home Assistant's own address, so it can read the theme variables Home
// Assistant sets on its page and use the same colours (light, dark, or a custom theme).
const THEME_VARS = {
  "--primary": ["--primary-color"],
  "--bg": ["--primary-background-color"],
  "--card": ["--ha-card-background", "--card-background-color"],
  "--text": ["--primary-text-color"],
  "--muted": ["--secondary-text-color"],
  "--line": ["--divider-color"],
  "--ok": ["--success-color"],
  "--warn": ["--warning-color"],
  "--bad": ["--error-color"],
  "--radius": ["--ha-card-border-radius"],
  "--font": ["--ha-font-family-body", "--paper-font-body1_-_font-family"],
};

function applyHaTheme() {
  let src;
  try {
    if (window.parent === window) return;
    src = getComputedStyle(window.parent.document.documentElement);
  } catch { return; } // not inside Home Assistant (or not the same origin): keep the defaults
  const root = document.documentElement;
  for (const [ours, theirs] of Object.entries(THEME_VARS)) {
    const v = theirs.map((n) => src.getPropertyValue(n).trim()).find(Boolean);
    if (v) root.style.setProperty(ours, v); else root.style.removeProperty(ours);
  }
  const bg = getComputedStyle(root).getPropertyValue("--bg").trim();
  let r, g, b;
  if (/^#[0-9a-f]{6}/i.test(bg)) {
    [r, g, b] = [1, 3, 5].map((i) => parseInt(bg.slice(i, i + 2), 16));
  } else if (/^#[0-9a-f]{3}\b/i.test(bg)) {
    [r, g, b] = [1, 2, 3].map((i) => parseInt(bg[i] + bg[i], 16));
  } else {
    const m = bg.match(/^rgba?\(\s*([\d.]+)[\s,]+([\d.]+)[\s,]+([\d.]+)/i);
    if (m) [r, g, b] = m.slice(1, 4).map(Number);
  }
  if (r !== undefined) root.dataset.scheme = (0.299 * r + 0.587 * g + 0.114 * b) / 255 < 0.5 ? "dark" : "light";
  else delete root.dataset.scheme;
}

function watchHaTheme() {
  applyHaTheme();
  try {
    const target = window.parent.document.documentElement;
    if (window.parent !== window) {
      new MutationObserver(applyHaTheme).observe(target, { attributes: true, attributeFilter: ["style", "class"] });
    }
  } catch { /* not inside Home Assistant */ }
  window.matchMedia("(prefers-color-scheme: dark)").addEventListener("change", applyHaTheme);
}

// All URLs are relative: the panel lives under Home Assistant's ingress path.
async function api(path, body) {
  const opts = body === undefined
    ? { credentials: "same-origin" }
    : { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) };
  const res = await fetch(path, opts);
  let data = null;
  try { data = await res.json(); } catch { /* not JSON */ }
  if (!res.ok) {
    const err = new Error((data && data.error) || `Request failed (${res.status})`);
    err.data = data;
    throw err;
  }
  return data;
}

function banner(text, kind = "error") {
  const b = $("#banner");
  b.textContent = text;
  b.className = `banner ${kind}`;
  b.hidden = !text;
  if (text) b.scrollIntoView({ behavior: "smooth", block: "nearest" });
}

const fmtDate = (iso) => new Date(iso).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
const keyName = (t) => ({ rsa8192: "RSA 8192", p384: "P-384" }[t] || t);

function daysText(days) {
  if (days < 0) return `expired ${-days} day${days === -1 ? "" : "s"} ago`;
  if (days === 0) return "expires today";
  return `${days} day${days === 1 ? "" : "s"} left`;
}
const daysClass = (days, remind = 30) => (days < 0 ? "bad" : days <= 14 ? "bad" : days <= remind ? "warn" : "ok");

const ACTIONS = {
  ca_created: "Created CA", ca_imported: "Imported CA", issued: "Issued", renewed: "Renewed",
  listed: "Listed", removed: "Stopped listing", revoked_all: "Revoked all; new CA", snoozed: "Snoozed reminder for",
  home_only_on: "Home only:", home_only_off: "Allowed away from home:", require_on: "Turned the requirement on",
  require_off: "Turned the requirement off", require_confirmed: "Confirmed the requirement setting",
  restart: "Restarted Home Assistant", settings: "Changed setting:",
};

function linkSelect(cert, appDevices) {
  const sel = document.createElement("select");
  sel.setAttribute("aria-label", `Which device is ${cert.name}?`);
  sel.append(new Option("This is…", ""));
  for (const a of appDevices.filter((x) => !x.cert)) sel.append(new Option(a.name, a.ha_device_id));
  sel.addEventListener("change", async () => {
    if (!sel.value) return;
    try { await post(`api/devices/${cert.id}/link`, { ha_device_id: sel.value }); } catch (e) { banner(e.message); }
  });
  return sel;
}

function selectedTargets() {
  const out = [];
  for (const c of $$("input[name=pick]:checked")) {
    const d = status.devices.find((x) => (x.ha_device_id ? `app:${x.ha_device_id}` : `cert:${x.cert.id}`) === c.value);
    if (d) out.push({ name: d.name, ha_device_id: d.ha_device_id, renew: !!d.cert });
  }
  const other = $("#form-issue").elements.other.value.trim();
  if (other) out.push({ name: other, ha_device_id: null, renew: status.devices.some((d) => d.cert && d.name === other) });
  return out;
}

function chosenDays() {
  const f = $("#form-issue");
  return f.elements.valid.value === "custom" ? +f.elements.days.value : +f.elements.valid.value;
}

function updateSelection() {
  if (!status || !status.ca) return;
  const targets = selectedTargets();
  const renew = targets.filter((x) => x.renew).length;
  const fresh = targets.length - renew;
  $("#issue-selection").textContent = targets.length
    ? `${targets.map((x) => x.name).join(", ")}: ${[fresh && `${fresh} new`, renew && `${renew} renewed`].filter(Boolean).join(", ")}.`
    : "Tick devices above, or name another device.";
  $("#issue-button").textContent = targets.length > 1 ? `Issue ${targets.length} certificates` : "Issue certificate";
  $("#issue-button").disabled = !targets.length;
  const days = chosenDays();
  const end = new Date(Date.now() + days * 86400000);
  const caEnd = new Date(status.ca.not_after);
  const remind = status.settings.remind_days;
  $("#validity-hint").textContent = (end > caEnd
    ? `The CA expires on ${fmtDate(status.ca.not_after)}, so these certificates end then, not after ${days} days. `
    : `They'll expire around ${fmtDate(end.toISOString())}. `) +
    `Home Assistant will remind you every day from ${remind} days before, until you renew. You can snooze it here.`;
}

// Questions use an in-page dialog, not window.confirm: some browsers and app web views (including the
// Home Assistant app's) answer confirm() by themselves or don't show it.
function ask(text, okLabel = "Continue") {
  const dlg = $("#ask");
  $("#ask-text").textContent = text;
  $("#ask-ok").textContent = okLabel;
  return new Promise((resolve) => {
    const done = (answer) => { dlg.removeEventListener("close", onClose); if (dlg.open) dlg.close(); resolve(answer); };
    const onClose = () => done(dlg.returnValue === "ok");
    dlg.returnValue = "";
    dlg.addEventListener("close", onClose);
    dlg.showModal();
    $("#ask-cancel").focus();
  });
}

function busy(text) {
  $("#busy-text").textContent = text;
  if (!$("#busy").open) $("#busy").showModal();
}
function idle() { if ($("#busy").open) $("#busy").close(); }

// A running job's id is kept in sessionStorage, so a reload doesn't lose its result (and passwords).
const JOB_KEY = "linkMtlsJob";

async function runJob(path, body, text) {
  busy(text);
  try {
    const { job } = await api(path, body);
    sessionStorage.setItem(JOB_KEY, JSON.stringify({ job, text }));
    return await pollJob(job);
  } finally {
    idle();
  }
}

async function pollJob(job) {
  let misses = 0;
  for (;;) {
    await new Promise((r) => setTimeout(r, 1500));
    let view;
    try {
      view = await api(`api/jobs/${job}`);
      misses = 0;
    } catch (e) {
      if (/No such job/.test(e.message)) { sessionStorage.removeItem(JOB_KEY); throw new Error("That result is no longer available (results are kept 15 minutes). Issue again."); }
      if (++misses > 20) throw e; // keep trying through short hiccups
      continue;
    }
    if (view.status === "running") continue;
    sessionStorage.removeItem(JOB_KEY);
    if (view.status === "failed") throw new Error(view.error);
    return { kind: view.kind, result: view.result };
  }
}

async function resumeJob() {
  const saved = sessionStorage.getItem(JOB_KEY);
  if (!saved) return;
  const { job, text } = JSON.parse(saved);
  busy(text || "Still working…");
  try {
    const { kind, result } = await pollJob(job);
    idle();
    await showJobResult(kind, result);
  } catch (e) {
    idle();
    banner(e.message);
  }
}

async function showJobResult(kind, r) {
  await refresh();
  if (kind === "create_ca") banner("CA created. Next: issue a certificate for each device.", "ok");
  else if (kind === "import_ca") banner("CA imported. Add the certificates it already signed under Devices → List a certificate made elsewhere.", "ok");
  else if (kind === "issue") showIssued(r.issued);
  else if (kind === "revoke_all") showRevoked(r);
}

function readFile(input) {
  const file = input.files[0];
  if (!file) return Promise.resolve(null);
  return new Promise((resolve, reject) => {
    const r = new FileReader();
    r.onload = () => resolve(String(r.result).split(",", 2)[1] || "");
    r.onerror = () => reject(new Error(`Couldn't read ${file.name}`));
    r.readAsDataURL(file);
  });
}

function wipe(form) {
  $$("input[type=password], input[type=file]", form).forEach((i) => { i.value = ""; });
  resetPassphrase(form);
}

// Rendering ---------------------------------------------------------------------------------

async function refresh() {
  try {
    status = await api("api/status");
  } catch (e) {
    banner(e.message);
    return;
  }
  render();
}

function render() {
  const s = status;
  $("#setup").hidden = !!s.ca;
  for (const id of ["ca", "devices", "http", "revoke", "history"]) $(`#${id}`).hidden = !s.ca;
  if (!s.ca) return;

  $("#ca-name").textContent = s.ca.name;
  $("#ca-type").textContent = keyName(s.ca.key_type);
  $("#ca-expiry").innerHTML = "";
  $("#ca-expiry").append(`${fmtDate(s.ca.not_after)} `, pill(daysText(s.ca.days_left), daysClass(s.ca.days_left)));
  $("#ca-installed").textContent = s.ca.installed ? `Yes, ${s.core_ca_path}` : `Not yet (${s.core_ca_path})`;

  const caSnooze = $("#ca-snooze");
  caSnooze.innerHTML = "";
  if (s.ca.snoozed_until) {
    caSnooze.append(pill(`reminder snoozed to ${fmtDate(s.ca.snoozed_until)}`, "muted"));
  } else if (s.ca.days_left <= Math.max(90, s.settings.remind_days)) {
    caSnooze.append(button("Snooze reminder 1 day", () => post("api/devices/ca/snooze", { days: 1 })));
    caSnooze.append(button("Snooze 7 days", () => post("api/devices/ca/snooze", { days: 7 })));
  }

  const warn = $("#ca-warning");
  warn.hidden = s.ca.days_left >= 365;
  warn.textContent = s.ca.days_left < 0
    ? "The CA has expired: no certificate works remotely. Use Revoke all to make a new CA and new certificates."
    : `The CA expires on ${fmtDate(s.ca.not_after)}. Certificates can't last longer than the CA, so new ones end then too. ` +
      "Before that date, use Revoke all to make a new CA, then import the new certificates on every device.";

  const errLine = $("#app-devices-error");
  errLine.hidden = !s.app_devices_error;
  errLine.textContent = s.app_devices_error
    ? `Couldn't read the Home Assistant app's devices (${s.app_devices_error}). You can still add a device by name.`
    : "";

  const rows = $("#device-rows");
  const ticked = new Set($$("input[name=pick]:checked", rows).map((c) => c.value));
  rows.innerHTML = "";
  $("#no-devices").hidden = s.devices.length > 0;
  const remind = s.settings.remind_days;
  const appDevices = s.devices.filter((d) => d.kind === "app");
  for (const d of s.devices) {
    const key = d.ha_device_id ? `app:${d.ha_device_id}` : `cert:${d.cert.id}`;
    const tr = document.createElement("tr");

    const pickCell = document.createElement("td");
    const cb = document.createElement("input");
    cb.type = "checkbox"; cb.name = "pick"; cb.value = key; cb.checked = ticked.has(key);
    cb.disabled = d.home_only;
    cb.setAttribute("aria-label", `Issue for ${d.name}`);
    cb.addEventListener("change", updateSelection);
    pickCell.append(cb);

    const name = document.createElement("td");
    name.append(d.name);
    if (d.model) { const m = document.createElement("div"); m.className = "hint"; m.textContent = d.model; name.append(m); }
    if (d.kind === "other") name.append(" ", pill(d.cert.source === "imported" ? "made elsewhere" : "not in the app", "muted"));

    const certCell = document.createElement("td");
    const act = document.createElement("td");
    act.className = "actions";
    if (d.cert) {
      const c = d.cert;
      certCell.append(`${fmtDate(c.not_after)} `, pill(daysText(c.days_left), daysClass(c.days_left, remind)));
      if (c.download) certCell.append(" ", pill(`download open, ${Math.ceil(c.download.expires_in / 60)} min`, "warn"));
      if (c.snoozed_until) certCell.append(" ", pill(`reminder snoozed to ${fmtDate(c.snoozed_until)}`, "muted"));
      if (c.days_left <= remind && !c.snoozed_until) {
        act.append(button("Snooze 1 day", () => post(`api/devices/${c.id}/snooze`, { days: 1 })));
        act.append(button("Snooze 7 days", () => post(`api/devices/${c.id}/snooze`, { days: 7 })));
      }
      if (c.download) act.append(button("Cancel download", () => post(`api/devices/${c.id}/cancel-download`)));
      if (d.kind === "other" && appDevices.some((a) => !a.cert)) act.append(linkSelect(c, appDevices));
      act.append(button("Stop listing", () => forget(c)));
    } else if (d.home_only) {
      certCell.append(pill("home only", "muted"), " ");
      const h = document.createElement("span"); h.className = "hint"; h.textContent = "Works at home, never away.";
      certCell.append(h);
      act.append(button("Allow away from home", () => post(`api/app-devices/${d.ha_device_id}/home-only`, { on: false, name: d.name })));
    } else {
      certCell.append(pill("no certificate", "muted"));
      act.append(button("Home only", () => post(`api/app-devices/${d.ha_device_id}/home-only`, { on: true, name: d.name })));
    }
    tr.append(pickCell, name, certCell, act);
    rows.append(tr);
  }
  updateSelection();
  $("#form-remind").elements.remind_days.value = remind;

  const keep = $("#keep-list");
  keep.innerHTML = "";
  const withCerts = s.devices.filter((d) => d.cert);
  if (!withCerts.length) keep.textContent = "No certificates yet.";
  for (const d of withCerts) {
    const l = document.createElement("label");
    l.className = "check";
    const k = document.createElement("input");
    k.type = "checkbox"; k.name = "keep"; k.value = d.cert.id; k.checked = true;
    l.append(k, ` ${d.name}`);
    keep.append(l);
  }

  const hist = $("#history-rows");
  hist.innerHTML = "";
  $("#history").hidden = !s.history.length;
  for (const h of s.history) {
    const tr = document.createElement("tr");
    const when = document.createElement("td"); when.textContent = new Date(h.time).toLocaleString();
    const what = document.createElement("td");
    what.textContent = [ACTIONS[h.action] || h.action, h.subject, h.detail ? `(${h.detail})` : ""].filter(Boolean).join(" ");
    const who = document.createElement("td"); who.className = "hint"; who.textContent = h.user || "";
    tr.append(when, what, who);
    hist.append(tr);
  }

  renderHttp(s.http);
}

function renderHttp(h) {
  const body = $("#http-body");
  body.innerHTML = "";
  clearInterval(revertTimer);
  const p = (html) => { const e = document.createElement("p"); e.innerHTML = html; body.append(e); return e; };
  if (!h.available) {
    p("This add-on couldn't reach Home Assistant's HTTP settings, so do it by hand:");
    const ol = document.createElement("ol");
    ol.innerHTML = `<li>On your <b>local</b> address, open <a href="/config/network" target="_top">Settings → System → Network</a>,
      HTTP server → SSL/TLS.</li><li>Set <b>SSL peer certificate path</b> to <code>${status.core_ca_path}</code>, save,
      and confirm after the restart.</li><li>Turn on <b>Require client certificates for remote access</b>, save, and
      confirm again. Each change reverts by itself unless confirmed within 5 minutes.</li>`;
    body.append(ol);
    p(`<span class="hint">Reason: ${escapeHtml(h.error || "unknown")}</span>`);
    return;
  }
  if (h.pending && !h.pending.error) {
    const want = h.pending.required_remote ? "on" : "off";
    const line = p(`Home Assistant is trying the new setting (requirement <b>${want}</b>). If everything works, confirm it.
      Otherwise it switches back by itself.`);
    if (h.revert_at) {
      const span = document.createElement("b");
      line.append(" ", span);
      const tick = () => {
        const left = Math.max(0, Math.round((new Date(h.revert_at) - Date.now()) / 1000));
        span.textContent = `Reverts in ${Math.floor(left / 60)}:${String(left % 60).padStart(2, "0")}.`;
        if (!left) { clearInterval(revertTimer); setTimeout(refresh, 3000); }
      };
      tick();
      revertTimer = setInterval(tick, 1000);
    }
    body.append(button("Confirm: keep this setting", async () => {
      await post("api/http/confirm");
      banner("Confirmed.", "ok");
    }, "primary"));
    return;
  }
  if (h.pending && h.pending.error) {
    p(`<span class="bad">The last change didn't stick (${escapeHtml(h.pending.error_message || h.pending.error)}).
      Home Assistant went back to the previous setting.</span>`);
  }
  if (h.required_remote && h.ours) {
    p(`<span class="pill ok">On</span> Remote access through Home Assistant Link needs one of the certificates above.`);
    body.append(button("Turn the requirement off", () => setRequire(false)));
    p(`<span class="hint">Before removing this add-on, turn the requirement off. Certificates keep working without
      the add-on, but nothing could renew them, and devices would be locked out remotely when they expire.</span>`);
  } else if (h.required_remote) {
    p(`<span class="pill warn">On, with another CA</span> Home Assistant requires certificates from
      <code>${escapeHtml(h.peer_path || "")}</code>, not this add-on's CA.`);
    body.append(button("Switch to this add-on's CA", () => setRequire(true), "primary"));
  } else {
    p(`<span class="pill muted">Off</span> Anyone can reach the login page through the remote address.`);
    if (!status.devices.some((d) => d.cert)) p(`<span class="hint">Issue and install a certificate on at least one device first.</span>`);
    if (h.own_tls) p(`<span class="warn">Home Assistant serves HTTPS itself, so the local address will ask for a
      certificate too once this is on.</span>`);
    body.append(button("Require client certificates for remote access", () => setRequire(true), "primary"));
  }
}

function pill(text, cls) {
  const s = document.createElement("span");
  s.className = `pill ${cls}`;
  s.textContent = text;
  return s;
}

function button(text, onClick, cls = "") {
  const b = document.createElement("button");
  b.type = "button";
  b.textContent = text;
  if (cls) b.className = cls;
  b.addEventListener("click", async () => {
    b.disabled = true;
    try { await onClick(); } catch (e) { banner(e.message); } finally { b.disabled = false; }
  });
  return b;
}

const escapeHtml = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

async function post(path, body = {}) {
  const r = await api(path, body);
  await refresh();
  return r;
}

async function forget(d) {
  if (!(await ask(`Stop listing the certificate "${d.name}"?\n\nThis doesn't block it: its certificate keeps working until it expires or you use Revoke all. You'll just stop getting reminders for it.`, "Stop listing"))) return;
  await post(`api/devices/${d.id}/forget`);
}

async function setRequire(on) {
  if (on && !status.devices.some((d) => d.cert)) {
    if (!(await ask("No device has a certificate yet. With the requirement on, nothing can use the remote address.\n\nTurn it on anyway?", "Turn it on"))) return;
  }
  const msg = on
    ? "Home Assistant will restart (about a minute) with client certificates required on the remote address.\n\nDo this on your local address. After the restart, come back here and confirm within 5 minutes, or it switches back by itself."
    : "Home Assistant will restart without the requirement. Confirm afterwards within 5 minutes.";
  if (!(await ask(msg, on ? "Require and restart" : "Turn off and restart"))) return;
  let r;
  try {
    r = await api("api/http/require", { on });
  } catch (e) {
    if (!e.data || !e.data.can_confirm) throw e;
    if (!(await ask(`${e.message}\n\nIs this address only reachable at home (for example a name on your own network)? Continue only if so.`, "It's my home network"))) return;
    r = await api("api/http/require", { on, local_confirmed: true });
  }
  banner(r.restart ? "Home Assistant is restarting. This page reconnects by itself; then confirm." : "No change was needed.", "ok");
  if (r.unconfirmed) banner("Home Assistant didn't answer, probably because it's restarting. This page reconnects by itself; then check the setting and confirm.", "warn");
  if (r.restart) waitForRestart();
}

async function waitForRestart() {
  for (let i = 0; i < 90; i++) {
    await new Promise((r) => setTimeout(r, 4000));
    try { await refresh(); if (status.http.available && status.http.pending) return; } catch { /* still restarting */ }
  }
}

function showIssued(list, extraHtml = "") {
  const body = $("#result-body");
  body.innerHTML = extraHtml;
  for (const it of list) {
    const node = $("#tpl-issued").content.cloneNode(true);
    $(".i-name", node).textContent = it.name;
    $(".password", node).textContent = it.password.replace(/(\d{4})(?=\d)/g, "$1 ");
    if (it.qr_svg) $(".qr", node).innerHTML = it.qr_svg; // generated by the add-on, not user input
    const link = $(".url", node);
    if (it.url) {
      link.href = it.url;
      link.textContent = it.url;
      copyButton($(".url-copy", node), () => it.url, link);
    } else {
      link.removeAttribute("target");
      link.textContent = "The add-on couldn't work out its LAN address; set download_host in its configuration.";
      $(".url-copy", node).remove();
    }
    copyButton($(".pw-copy", node), () => it.password, $(".password", node));
    body.append(node);
  }
  $("#result").showModal();
}

// Forms --------------------------------------------------------------------------------------

// Generated passphrases: 24 characters from an unambiguous alphabet (no 0/O, 1/l/I), in groups of 4.
const PP_ALPHABET = "23456789abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ";
function generatePassphrase() {
  const out = [];
  const max = 256 - (256 % PP_ALPHABET.length); // reject bytes that would bias the choice
  while (out.length < 24) {
    const buf = crypto.getRandomValues(new Uint8Array(32));
    for (const b of buf) if (b < max && out.length < 24) out.push(PP_ALPHABET[b % PP_ALPHABET.length]);
  }
  return out.join("").match(/.{4}/g).join("-");
}

function setupPassphrase(pp) {
  const form = pp.closest("form");
  const gen = $(".pp-gen", pp), typed = $(".pp-type", pp), value = $(".pp-value", pp);
  const fresh = () => { value.textContent = generatePassphrase(); form.elements.pp_saved.checked = false; };
  $$("input[name=pp_mode]", pp).forEach((r) => r.addEventListener("change", () => {
    const g = form.elements.pp_mode.value === "gen";
    gen.hidden = !g; typed.hidden = g;
    if (g && !value.textContent) fresh();
    $$("input[type=password]", typed).forEach((i) => { i.required = !g && i.dataset.required === "1"; });
  }));
  $$("input[type=password]", typed).forEach((i) => { i.dataset.required = i.required ? "1" : "0"; });
  $(".pp-again", pp).addEventListener("click", fresh);
  copyButton($(".pp-copy", pp), () => value.textContent, value);
}

// A Copy button: copies text(), or, where the browser won't, selects `shown` so it can be copied by hand.
function copyButton(button, text, shown) {
  const label = button.textContent;
  button.addEventListener("click", async () => {
    const ok = await copyText(text());
    if (!ok) selectText(shown);
    button.textContent = ok ? "Copied" : "Selected: press ⌘C or Ctrl+C";
    setTimeout(() => { button.textContent = label; }, ok ? 2000 : 6000);
  });
}

// navigator.clipboard only exists on https (a "secure context"); Home Assistant is often plain http on the
// home network, where the older execCommand("copy") still works.
async function copyText(text) {
  if (window.isSecureContext && navigator.clipboard) {
    try { await navigator.clipboard.writeText(text); return true; } catch { /* fall through */ }
  }
  const area = document.createElement("textarea");
  area.value = text;
  area.setAttribute("readonly", "");
  area.style.cssText = "position:fixed;top:0;left:0;opacity:0;";
  document.body.append(area);
  area.select();
  let ok = false;
  try { ok = document.execCommand("copy"); } catch { ok = false; }
  area.remove();
  return ok;
}

function selectText(el) {
  const range = document.createRange();
  range.selectNodeContents(el);
  const sel = window.getSelection();
  sel.removeAllRanges();
  sel.addRange(range);
}

function resetPassphrase(form) {
  const pp = $(".pp", form);
  if (!pp) return;
  $(".pp-value", pp).textContent = "";
  form.elements.pp_saved.checked = false;
  const typeRadio = $("input[name=pp_mode][value=type]", pp);
  typeRadio.checked = true;
  typeRadio.dispatchEvent(new Event("change"));
}

function samePass(form) {
  if (form.elements.pp_mode && form.elements.pp_mode.value === "gen") {
    if (!form.elements.pp_saved.checked) throw new Error("Save the generated passphrase in your password manager, then tick the box");
    return $(".pp-value", form).textContent;
  }
  const a = form.elements.passphrase.value, b = form.elements.passphrase2.value;
  if (a !== b) throw new Error("The two passphrases don't match");
  return a;
}

// A form's error goes right above its button, where the eye is (the page banner can be scrolled out of
// sight, especially inside Home Assistant's frame).
function formMessage(form, text) {
  let msg = $(".form-msg", form);
  if (!msg) {
    msg = document.createElement("div");
    msg.className = "banner error form-msg";
    msg.setAttribute("role", "alert");
    const button = form.querySelector("[type=submit]");
    (button ? button.parentNode : form).insertBefore(msg, button);
  }
  msg.textContent = text;
  msg.hidden = !text;
  if (text) msg.scrollIntoView({ behavior: "smooth", block: "center" });
}

function onSubmit(id, fn) {
  $(id).addEventListener("submit", async (ev) => {
    ev.preventDefault();
    banner("");
    formMessage(ev.target, "");
    try { await fn(ev.target); } catch (e) { formMessage(ev.target, e.message); }
  });
  $(id).addEventListener("change", (ev) => formMessage(ev.currentTarget, ""));
}

onSubmit("#form-create", async (f) => {
  const passphrase = samePass(f);
  const kt = f.elements.key_type.value;
  const body = { key_type: kt, name: f.elements.name.value, days: +f.elements.days.value, passphrase };
  wipe(f);
  const { kind, result } = await runJob("api/ca/create", body,
    kt === "rsa8192" ? "Making an RSA 8192 key. This can take a few minutes…" : "Making the CA…");
  await showJobResult(kind, result);
});

onSubmit("#form-import", async (f) => {
  const same = f.elements.same.checked;
  const passphrase = same ? f.elements.key_passphrase.value : samePass(f);
  const body = {
    cert: await readFile(f.elements.cert),
    key: await readFile(f.elements.key),
    key_passphrase: f.elements.key_passphrase.value,
    passphrase,
  };
  wipe(f);
  const { kind, result } = await runJob("api/ca/import", body, "Importing the CA…");
  await showJobResult(kind, result);
});

onSubmit("#form-issue", async (f) => {
  const targets = selectedTargets().map(({ name, ha_device_id }) => ({ name, ha_device_id }));
  if (!targets.length) throw new Error("Tick at least one device, or name another device");
  const body = { targets, days: chosenDays(), passphrase: f.elements.passphrase.value };
  wipe(f);
  f.elements.other.value = "";
  $$("input[name=pick]").forEach((c) => { c.checked = false; });
  const text = targets.length > 1 ? `Making ${targets.length} keys and certificates…` : "Making the device's key and certificate…";
  const { kind, result } = await runJob("api/devices/issue", body, text);
  await showJobResult(kind, result);
});

onSubmit("#form-remind", async (f) => {
  await post("api/settings", { remind_days: +f.elements.remind_days.value });
  banner("Saved.", "ok");
});

onSubmit("#form-register", async (f) => {
  await api("api/devices/import", { file: await readFile(f.elements.file) });
  wipe(f);
  await refresh();
  banner("Added to the list.", "ok");
});

onSubmit("#form-revoke", async (f) => {
  const passphrase = samePass(f);
  const keep = $$("input[name=keep]:checked", f).map((c) => c.value);
  const question = keep.length
    ? `Make a new CA and re-issue ${keep.length} certificate(s)?\n\nAfter Home Assistant restarts, every current certificate stops working remotely until the new ones are imported.`
    : "Make a new CA?\n\nNo certificates are re-issued. Any certificate made with the old CA stops working remotely.";
  if (!(await ask(question, "Make a new CA"))) return;
  const body = {
    keep, key_type: f.elements.key_type.value, name: f.elements.name.value,
    ca_days: +f.elements.ca_days.value, device_days: +f.elements.device_days.value,
    old_passphrase: f.elements.old_passphrase.value, passphrase,
  };
  wipe(f);
  const { kind, result } = await runJob("api/revoke-all", body, "Making a new CA and certificates. RSA 8192 keys can take several minutes…");
  await showJobResult(kind, result);
});

function showRevoked(r) {
  if (!r.restart_needed) {
    showIssued(r.issued, `<div class="banner ok"><p>New CA ready. Home Assistant isn't using a CA for remote access yet,
      so no restart is needed.</p></div>`);
    return;
  }
  const restart = `<div class="banner warn"><p>New CA written. The old certificates still work until Home Assistant restarts.
    Save the passwords below first.</p><button type="button" id="restart-now" class="danger">Restart Home Assistant now</button></div>`;
  showIssued(r.issued, restart);
  $("#restart-now").addEventListener("click", async (ev) => {
    ev.target.disabled = true;
    try { await api("api/restart", {}); ev.target.textContent = "Restarting…"; } catch (e) { banner(e.message); }
  });
}

// Tabs and small behaviours
$$(".tab").forEach((t) => t.addEventListener("click", () => {
  $$(".tab").forEach((x) => x.classList.toggle("active", x === t));
  $$("[data-panel]").forEach((p) => { p.hidden = p.dataset.panel !== t.dataset.tab; });
}));
$("#form-import").elements.same.addEventListener("change", (e) => {
  $(".new-pass").hidden = e.target.checked;
  $$(".new-pass .pp-type input[type=password]").forEach((i) => {
    i.dataset.required = e.target.checked ? "0" : "1";
    i.required = !e.target.checked && $("#form-import").elements.pp_mode.value === "type";
  });
});
$("#result").addEventListener("close", () => { $("#result-body").innerHTML = ""; });
$$(".pp").forEach(setupPassphrase);
$("#form-issue").elements.valid.addEventListener("change", (e) => {
  $(".custom-days").hidden = e.target.value !== "custom";
  updateSelection();
});
$("#form-issue").elements.days.addEventListener("input", updateSelection);
$("#form-issue").elements.other.addEventListener("input", updateSelection);

watchHaTheme();
refresh().then(resumeJob);
setInterval(() => { if (!$("#result").open && !$("#busy").open) refresh(); }, 30000);
