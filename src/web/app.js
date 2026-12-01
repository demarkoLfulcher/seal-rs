// SEAL verification page. All server-provided text is inserted with
// textContent (never innerHTML) because file names and record fields
// are attacker-controlled.
"use strict";

const $ = (id) => document.getElementById(id);
let status = null;

function el(tag, attrs, ...children) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === "class") n.className = v;
    else n.setAttribute(k, v);
  }
  for (const c of children) {
    if (c === null || c === undefined) continue;
    n.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return n;
}

const STATUS_LABEL = {
  valid: "Valid",
  unauthenticated: "Unauthenticated",
  not_validated: "Not validated",
  invalid: "Invalid",
  revoked: "Revoked",
};

function overall(report) {
  const rc = report.return_code;
  if (rc & 0x10) return ["revoked", "Revoked"];
  if (rc & 0x01) return ["invalid", "Invalid"];
  if (rc & 0x80) return ["error", "Error"];
  if (rc & 0x02) return ["unsigned", "No signature"];
  if (rc & 0x04) return ["not_validated", "Not validated"];
  if (rc & 0x08) return ["unauthenticated", "Unauthenticated"];
  return ["valid", "Valid"];
}

function fact(dl, label, value, mono) {
  if (value === null || value === undefined || value === "") return;
  dl.append(el("dt", {}, label), el("dd", mono ? { class: "mono" } : {}, value));
}

function renderRecord(r) {
  const box = el("div", { class: "record" });
  const title = el("div", { class: "record-title" },
    el("strong", {}, `Record #${r.number}`),
    el("span", { class: `badge s-${r.status}` }, STATUS_LABEL[r.status] || r.status),
    r.message ? el("span", { class: "msg" }, r.message) : null);
  box.append(title);

  const dl = el("dl", { class: "facts" });
  const unverified = !(r.status === "valid" || r.status === "unauthenticated");
  const pre = unverified ? "Unverified " : "";
  fact(dl, `${pre}Signed by`, r.signed_by ? r.signed_by + (r.user_id ? ` (user ${r.user_id})` : "") : null);
  fact(dl, `${pre}Signed on`, r.signed_on);
  fact(dl, "Copyright", r.copyright);
  fact(dl, "Comment", r.info || r.comment);
  fact(dl, "Covers", r.span);
  fact(dl, "Inside", r.embedded_in);
  fact(dl, "Key", r.key_algorithm ? `${r.key_algorithm} ${r.key_bits} bits` : null);
  fact(dl, "Key source", r.key_source);
  fact(dl, "Digest", r.digest_algorithm && r.digest ? `${r.digest_algorithm} ${r.digest}` : null, true);
  box.append(dl);

  const notes = el("ul", { class: "notes" });
  for (const e of r.errors || []) notes.append(el("li", { class: "err" }, e));
  for (const w of r.warnings || []) notes.append(el("li", { class: "warn" }, w));
  if (notes.childElementCount) box.append(notes);
  return box;
}

function renderReport(card, report) {
  const [cls, label] = overall(report);
  card.querySelector(".badge").className = `badge s-${cls}`;
  card.querySelector(".badge").textContent = label;
  card.querySelector(".file-meta").textContent = report.format || "";
  const body = card.querySelector(".card-body");
  body.replaceChildren();
  for (const r of report.records) body.append(renderRecord(r));
  const notes = el("ul", { class: "notes" });
  for (const m of report.messages || []) notes.append(el("li", { class: "info" }, m));
  for (const w of report.warnings || []) notes.append(el("li", { class: "warn" }, w));
  if (notes.childElementCount) body.append(notes);
}

function newCard(name, container) {
  const card = el("article", { class: "card" },
    el("div", { class: "card-head" },
      el("div", {}, el("div", { class: "file-name" }, name), el("div", { class: "file-meta" }, "")),
      el("span", { class: "badge s-pending" }, "Checking…")),
    el("div", { class: "card-body" }));
  container.prepend(card);
  return card;
}

async function verifyBlob(name, blob, mtime, card) {
  const headers = { "Content-Type": "application/octet-stream" };
  const dns = $("dns-txt").value.trim();
  if (dns) headers["X-Seal-Dns"] = dns.replace(/\s+/g, " ");
  const q = new URLSearchParams({ name });
  if (mtime) q.set("mtime", String(mtime));
  try {
    const res = await fetch(`/api/verify?${q}`, { method: "POST", headers, body: blob });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    renderReport(card, data);
  } catch (e) {
    card.querySelector(".badge").className = "badge s-error";
    card.querySelector(".badge").textContent = "Error";
    card.querySelector(".card-body").replaceChildren(
      el("ul", { class: "notes" }, el("li", { class: "err" }, e.message)));
  }
}

function verifyFiles(files) {
  const results = $("results");
  // All files are sent at once; the server verifies them in parallel
  // when it runs with --concurrent.
  return Promise.all([...files].map((f) =>
    verifyBlob(f.name, f, f.lastModified, newCard(f.name, results))));
}

function setupDrop(drop, input, onFiles) {
  for (const ev of ["dragenter", "dragover"]) {
    drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.add("over"); });
  }
  for (const ev of ["dragleave", "drop"]) {
    drop.addEventListener(ev, () => drop.classList.remove("over"));
  }
  drop.addEventListener("drop", (e) => {
    e.preventDefault();
    if (e.dataTransfer && e.dataTransfer.files.length) onFiles(e.dataTransfer.files);
  });
  input.addEventListener("change", () => { if (input.files.length) onFiles(input.files); });
}

function selectTab(which) {
  const verify = which === "verify";
  $("tab-verify").setAttribute("aria-selected", String(verify));
  $("tab-sign").setAttribute("aria-selected", String(!verify));
  $("verify-panel").hidden = !verify;
  $("sign-panel").hidden = verify;
}

function filenameFrom(res, fallback) {
  const cd = res.headers.get("Content-Disposition") || "";
  const m = /filename="([^"]+)"/.exec(cd);
  return m ? m[1] : fallback;
}

async function signFiles(files) {
  const button = $("sign-button");
  button.disabled = true;
  const results = $("sign-results");
  const params = new URLSearchParams();
  for (const [k, id] of [["info", "sign-info"], ["copyright", "sign-copyright"], ["id", "sign-id"]]) {
    const v = $(id).value.trim();
    if (v) params.set(k, v);
  }
  if ($("sign-append").checked) params.set("append", "1");
  const headers = { "Content-Type": "application/octet-stream" };
  const key = $("sign-apikey").value;
  if (key) headers["X-Api-Key"] = key;

  await Promise.all([...files].map(async (f) => {
    const card = newCard(f.name, results);
    const q = new URLSearchParams(params);
    q.set("name", f.name);
    try {
      const res = await fetch(`/api/sign?${q}`, { method: "POST", headers, body: f });
      if (!res.ok) {
        const data = await res.json().catch(() => ({}));
        throw new Error(data.error || `HTTP ${res.status}`);
      }
      const blob = await res.blob();
      const outName = filenameFrom(res, f.name);
      const url = URL.createObjectURL(blob);
      const link = el("a", { class: "download", href: url, download: outName }, `Download ${outName}`);
      card.querySelector(".file-name").textContent = outName;
      await verifyBlob(outName, blob, Date.now(), card);
      card.querySelector(".card-body").prepend(el("p", {}, link));
      link.click();
    } catch (e) {
      card.querySelector(".badge").className = "badge s-error";
      card.querySelector(".badge").textContent = "Not signed";
      card.querySelector(".card-body").replaceChildren(
        el("ul", { class: "notes" }, el("li", { class: "err" }, e.message)));
    }
  }));
  button.disabled = false;
}

async function loadStatus() {
  const pill = $("server-status");
  try {
    const res = await fetch("/api/status");
    status = await res.json();
    const mode = status.concurrent ? `concurrent, ${status.workers} workers` : "sequential";
    pill.textContent = `v${status.version} · ${status.signing ? "signing on" : "verify only"} · ${mode}`;
    if (status.signing) {
      $("tab-sign").hidden = false;
      $("sign-key-info").textContent =
        `Signs as ${status.domain} with ${status.ka.toUpperCase()}-${status.key_bits} (${status.da}, sf=${status.sf}).`;
      $("apikey-wrap").hidden = !status.auth_required;
    }
    if (!status.dns_override) $("dns-txt").closest("details").hidden = true;
  } catch (e) {
    pill.textContent = "Server unavailable";
  }
}

document.addEventListener("DOMContentLoaded", () => {
  setupDrop($("drop"), $("verify-files"), verifyFiles);
  let pending = null;
  setupDrop($("sign-drop"), $("sign-files"), (files) => {
    pending = files;
    $("sign-files-label").textContent = [...files].map((f) => f.name).join(", ");
  });
  $("sign-form").addEventListener("submit", (e) => {
    e.preventDefault();
    const files = pending || $("sign-files").files;
    if (files && files.length) signFiles(files);
  });
  $("tab-verify").addEventListener("click", () => selectTab("verify"));
  $("tab-sign").addEventListener("click", () => selectTab("sign"));
  loadStatus();
});
