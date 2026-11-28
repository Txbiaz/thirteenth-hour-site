// Thirteenth Hour – interne Projektseite.
// Lädt payload.json, entschlüsselt sie im Browser (PBKDF2-SHA-256 → AES-256-GCM)
// und rendert Navigation, Seiten und Diagramme. Enthält selbst keine Projektinhalte.
(() => {
  "use strict";

  // Einbetten in fremde Seiten verhindern (frame-ancestors geht per <meta> nicht).
  if (window.top !== window.self) {
    document.documentElement.hidden = true;
    try { window.top.location.replace(window.self.location.href); } catch (_) { /* bleibt verborgen */ }
    return;
  }

  const SESSION_KEY = "th-site-key";
  const THEME_KEY = "th-theme";
  const AAD = "thirteenth-hour-site";
  const MAX_TRIES = 5;
  const LOCK_MS = 30_000;

  const enc = new TextEncoder();
  const dec = new TextDecoder();
  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));
  const b64ToBytes = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
  const bytesToB64 = (u8) => { let s = ""; u8.forEach((b) => { s += String.fromCharCode(b); }); return btoa(s); };

  const store = {
    get(area, key) { try { return window[area].getItem(key); } catch (_) { return null; } },
    set(area, key, val) { try { window[area].setItem(key, val); } catch (_) { /* privat/blockiert */ } },
    del(area, key) { try { window[area].removeItem(key); } catch (_) { /* egal */ } },
  };

  // ---------- Theme ----------
  const THEMES = ["system", "light", "dark"];
  const THEME_LABEL = { system: "Theme: System", light: "Theme: Hell", dark: "Theme: Dunkel" };
  function applyTheme(t) {
    if (t === "light" || t === "dark") document.documentElement.setAttribute("data-theme", t);
    else document.documentElement.removeAttribute("data-theme");
  }
  applyTheme(store.get("localStorage", THEME_KEY) || "system");

  // ---------- Krypto ----------
  async function fetchPayload() {
    const res = await fetch("payload.json", { cache: "no-store", credentials: "omit", redirect: "error" });
    if (!res.ok) throw new Error("Die verschlüsselten Inhalte konnten nicht geladen werden.");
    const p = await res.json();
    if (p.v !== 1 || p.kdf !== "PBKDF2-SHA256" || p.cipher !== "AES-256-GCM") throw new Error("Unbekanntes Format der Inhalte.");
    return p;
  }
  async function deriveKey(password, p) {
    const base = await crypto.subtle.importKey("raw", enc.encode(password.normalize("NFC")), "PBKDF2", false, ["deriveKey"]);
    return crypto.subtle.deriveKey(
      { name: "PBKDF2", salt: b64ToBytes(p.salt), iterations: p.iter, hash: "SHA-256" },
      base, { name: "AES-GCM", length: 256 }, true, ["decrypt"]);
  }
  async function decryptWith(key, p) {
    const plain = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: b64ToBytes(p.iv), additionalData: enc.encode(AAD) }, key, b64ToBytes(p.ct));
    return JSON.parse(dec.decode(plain));
  }

  // ---------- Login ----------
  let payload = null;
  let fails = 0;
  let lockedUntil = 0;

  async function tryStoredKey() {
    const raw = store.get("sessionStorage", SESSION_KEY);
    if (!raw) return false;
    try {
      const { id, k } = JSON.parse(raw);
      if (id !== payload.id) { store.del("sessionStorage", SESSION_KEY); return false; }
      const key = await crypto.subtle.importKey("raw", b64ToBytes(k), { name: "AES-GCM" }, false, ["decrypt"]);
      render(await decryptWith(key, payload));
      return true;
    } catch (_) {
      store.del("sessionStorage", SESSION_KEY);
      return false;
    }
  }

  async function onSubmit(ev) {
    ev.preventDefault();
    const msg = $("#gate-msg");
    const btn = $("#unlock");
    const input = $("#pw");
    const now = Date.now();
    if (now < lockedUntil) {
      msg.textContent = `Zu viele Versuche. Bitte ${Math.ceil((lockedUntil - now) / 1000)} s warten.`;
      return;
    }
    if (!input.value) { msg.textContent = "Bitte das Passwort eingeben."; input.focus(); return; }
    btn.disabled = true;
    msg.textContent = "Entschlüssele …";
    try {
      const key = await deriveKey(input.value, payload);
      const content = await decryptWith(key, payload);
      if ($("#remember").checked) {
        const rawKey = new Uint8Array(await crypto.subtle.exportKey("raw", key));
        store.set("sessionStorage", SESSION_KEY, JSON.stringify({ id: payload.id, k: bytesToB64(rawKey) }));
      }
      input.value = "";
      render(content);
    } catch (_) {
      fails += 1;
      input.value = "";
      if (fails >= MAX_TRIES) {
        lockedUntil = Date.now() + LOCK_MS;
        fails = 0;
        msg.textContent = "Passwort falsch. Zu viele Versuche, bitte 30 s warten.";
      } else {
        msg.textContent = "Das Passwort ist falsch. Bitte erneut versuchen.";
      }
      input.focus();
    } finally {
      btn.disabled = false;
    }
  }

  // ---------- Rendering ----------
  function render(content) {
    const app = $("#app");
    // Layout: Seitenleiste links (Desktop) bzw. Klappmenü mit Kopfzeile (Handy).
    app.innerHTML =
      '<div class="shell">' +
      '<header class="mobilebar"><button class="btn ghost" type="button" id="menu-btn" aria-controls="sidenav" aria-expanded="false">Menü</button>' +
      '<a class="brand" href="#start">Thirteenth Hour</a></header>' +
      '<aside class="sidenav" id="sidenav" aria-label="Navigation">' +
      '<a class="brand" href="#start">Thirteenth Hour</a>' +
      '<nav class="views-nav" aria-label="Seiten"><ul id="nav"></ul></nav>' +
      '<div class="top-actions"><button class="btn ghost" type="button" id="theme-btn"></button>' +
      '<button class="btn ghost" type="button" id="logout-btn">Abmelden</button></div>' +
      "</aside>" +
      '<div class="side-backdrop" id="side-backdrop" hidden></div>' +
      '<div class="content"><main id="views">' + content.html + "</main>" +
      '<footer class="site-foot"><div class="wrap">Interner Projektbereich · Stand ' + escapeText(content.built || "") +
      " · Inhalte sind vertraulich.</div></footer></div>" +
      "</div>";

    // Inline-Styles kommen als data-s und werden per CSSOM gesetzt (CSP ohne 'unsafe-inline').
    $$("[data-s]", app).forEach((el) => { el.style.cssText = el.getAttribute("data-s"); el.removeAttribute("data-s"); });

    renderFiles(Array.isArray(content.files) ? content.files : []);
    buildNav();
    renderCharts(content.data && content.data.charts ? content.data.charts : {});
    renderDial();
    bindTooltips(app);
    bindTopActions();
    bindMobileMenu();
    if (content.comments && content.comments.token) initComments(content.comments);

    $("#gate").remove();
    app.hidden = false;
    route();
    window.addEventListener("hashchange", route);
  }

  // Handy: Seitenleiste als Klappmenü
  function bindMobileMenu() {
    const btn = $("#menu-btn");
    const backdrop = $("#side-backdrop");
    const setOpen = (open) => {
      document.body.classList.toggle("nav-open", open);
      backdrop.hidden = !open;
      btn.setAttribute("aria-expanded", String(open));
      if (open) { const cur = $('#nav a[aria-current="page"]') || $("#nav a"); if (cur) cur.focus(); }
    };
    btn.addEventListener("click", () => setOpen(!document.body.classList.contains("nav-open")));
    backdrop.addEventListener("click", () => setOpen(false));
    document.addEventListener("keydown", (e) => { if (e.key === "Escape" && document.body.classList.contains("nav-open")) { setOpen(false); btn.focus(); } });
    window.addEventListener("hashchange", () => setOpen(false));
  }

  // ---------- Interne Dateien (nur im verschlüsselten Payload) ----------
  function node(tag, cls, text) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text != null) n.textContent = text;
    return n;
  }
  function renderFiles(files) {
    if (!files.length) return;
    const view = node("div", "view");
    view.dataset.view = "dateien";
    view.dataset.title = "Interne Dateien";
    const section = node("section");
    const wrap = node("div", "wrap");
    wrap.appendChild(node("div", "eyebrow", "Nur verschlüsselt · nicht in Git"));
    wrap.appendChild(node("h2", null, "Interne Dateien"));
    wrap.appendChild(node("p", "lede", "Diese Dateien liegen nur lokal im Projektordner und erscheinen ausschließlich hier, im verschlüsselten Bereich. Sie sind in keinem Repository gespeichert."));
    files.forEach((f, i) => {
      const card = node("div", "card file-card mt-16");
      card.appendChild(node("h3", null, f.title || f.name));
      card.appendChild(node("p", "note mono", `${f.path} · ${(f.size / 1024).toFixed(1)} KB`));
      if (f.note) card.appendChild(node("p", null, f.note));
      const actions = node("div", "file-actions");
      const dl = node("button", "btn ghost", "Herunterladen");
      dl.type = "button";
      dl.addEventListener("click", () => {
        const url = URL.createObjectURL(new Blob([f.text], { type: "text/plain;charset=utf-8" }));
        const a = document.createElement("a");
        a.href = url; a.download = f.name; a.rel = "noopener";
        document.body.appendChild(a); a.click(); a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
      });
      const copy = node("button", "btn ghost", "Kopieren");
      copy.type = "button";
      copy.addEventListener("click", async () => {
        try { await navigator.clipboard.writeText(f.text); copy.textContent = "Kopiert"; }
        catch (_) { copy.textContent = "Kopieren nicht möglich"; }
        setTimeout(() => { copy.textContent = "Kopieren"; }, 2000);
      });
      const toggle = node("button", "btn ghost", "Code anzeigen");
      toggle.type = "button";
      const pre = node("pre", "code-view");
      pre.id = `file-${i}`;
      pre.hidden = true;
      pre.appendChild(node("code", null, f.text));
      toggle.setAttribute("aria-controls", pre.id);
      toggle.setAttribute("aria-expanded", "false");
      toggle.addEventListener("click", () => {
        pre.hidden = !pre.hidden;
        toggle.textContent = pre.hidden ? "Code anzeigen" : "Code ausblenden";
        toggle.setAttribute("aria-expanded", String(!pre.hidden));
      });
      actions.append(toggle, dl, copy);
      card.append(actions, pre);
      wrap.appendChild(card);
    });
    section.appendChild(wrap);
    view.appendChild(section);
    const views = $("#views");
    const sources = $('.view[data-view="quellen"]', views);
    views.insertBefore(view, sources || null);
  }

  function escapeText(s) { const d = document.createElement("div"); d.textContent = s; return d.innerHTML; }

  let views = [];
  function buildNav() {
    views = $$(".view[data-view]");
    const nav = $("#nav");
    views.forEach((v, i) => {
      const li = document.createElement("li");
      li.appendChild(viewLink(v, "", ""));
      nav.appendChild(li);
      // Vor/Zurück unter jeder Seite
      const pager = document.createElement("div");
      pager.className = "wrap pager";
      pager.appendChild(views[i - 1] ? viewLink(views[i - 1], "← ", "") : document.createElement("span"));
      pager.appendChild(views[i + 1] ? viewLink(views[i + 1], "", " →") : document.createElement("span"));
      v.appendChild(pager);
    });
  }
  function viewLink(v, pre, post) {
    const a = document.createElement("a");
    a.href = "#" + v.dataset.view;
    a.textContent = pre + (v.dataset.title || v.dataset.view) + post;
    return a;
  }

  function route() {
    const id = (location.hash || "").replace(/^#/, "");
    let target = views.find((v) => v.dataset.view === id);
    let anchor = null;
    if (!target && id) {
      // Anker innerhalb einer Seite (z. B. alte Abschnitts-IDs)
      anchor = document.getElementById(id);
      if (anchor) target = anchor.closest(".view");
    }
    if (!target) target = views[0];
    views.forEach((v) => v.classList.toggle("active", v === target));
    $$("#nav a").forEach((a) => {
      if (a.getAttribute("href") === "#" + target.dataset.view) a.setAttribute("aria-current", "page");
      else a.removeAttribute("aria-current");
    });
    document.title = (target.dataset.title || "Projekt") + " · Thirteenth Hour";
    if (anchor) anchor.scrollIntoView(); else window.scrollTo(0, 0);
  }

  function bindTopActions() {
    const themeBtn = $("#theme-btn");
    const current = () => store.get("localStorage", THEME_KEY) || "system";
    themeBtn.textContent = THEME_LABEL[current()];
    themeBtn.addEventListener("click", () => {
      const next = THEMES[(THEMES.indexOf(current()) + 1) % THEMES.length];
      store.set("localStorage", THEME_KEY, next);
      applyTheme(next);
      themeBtn.textContent = THEME_LABEL[next];
    });
    $("#logout-btn").addEventListener("click", () => {
      store.del("sessionStorage", SESSION_KEY);
      location.replace(location.pathname);
    });
  }

  // ---------- Diagramme ----------
  const NS = "http://www.w3.org/2000/svg";
  function el(tag, attrs, parent) {
    const e = document.createElementNS(NS, tag);
    for (const k in attrs) e.setAttribute(k, attrs[k]);
    if (parent) parent.appendChild(e);
    return e;
  }
  const fmt = (n) => String(n).replace(".", ",");
  const col = (c) => `var(--${c})`;

  function renderCharts(charts) {
    for (const id in charts) {
      const svg = document.getElementById(id);
      if (!svg) continue;
      const c = charts[id];
      if (c.type === "stacked") stacked(svg, c);
      else if (c.type === "grouped") grouped(svg, c);
      else if (c.type === "ranges") ranges(svg, c);
    }
  }

  function stacked(svg, c) {
    const W = 480, h = 34, y = 4, gap = 2;
    let x = 0, lastEnd = -Infinity, line = 0;
    c.segments.forEach((s, i) => {
      const w = (s.v / 100) * W - (i < c.segments.length - 1 ? gap : 0);
      el("rect", { x: x.toFixed(1), y, width: Math.max(w, 1).toFixed(1), height: h, rx: 4, fill: col(s.c), "data-tip": `${s.k}: ${fmt(s.v)} %`, tabindex: 0 }, svg);
      const label = `${s.k} ${fmt(s.v)} %`, lw = label.length * 7.4;
      let lx = x; if (lx + lw > W) lx = W - lw;
      line = lx < lastEnd + 10 ? line + 1 : 0;
      el("text", { x: lx.toFixed(1), y: y + h + 18 + line * 16, class: "val" }, svg).textContent = label;
      lastEnd = lx + lw;
      x += w + gap;
    });
  }

  function grouped(svg, c) {
    const L = 36, R = 470, T = 12, B = 220;
    const ys = (v) => B - (v / c.max) * (B - T);
    c.ticks.forEach((v) => {
      el("line", { x1: L, x2: R, y1: ys(v), y2: ys(v), class: v === 0 ? "axis" : "grid-l" }, svg);
      el("text", { x: L - 6, y: ys(v) + 4, "text-anchor": "end" }, svg).textContent = v + c.unit;
    });
    const gw = (R - L) / c.groups.length, n = c.series.length, bw = Math.min(46, gw / 5), g = 2;
    c.groups.forEach((gr, gi) => {
      const cx = L + gw * gi + gw / 2, sx = cx - (bw * n + g * (n - 1)) / 2;
      gr.vals.forEach((v, i) => {
        const x = sx + i * (bw + g), y = ys(v);
        const d = `M${x},${B} V${y + 4} Q${x},${y} ${x + 4},${y} H${x + bw - 4} Q${x + bw},${y} ${x + bw},${y + 4} V${B} Z`;
        el("path", { d, fill: col(c.series[i].c), "data-tip": `${gr.k} · ${c.series[i].name}: ${fmt(v)}${c.unit}`, tabindex: 0 }, svg);
        el("text", { x: x + bw / 2, y: y - 6, "text-anchor": "middle", class: "val" }, svg).textContent = fmt(v);
      });
      el("text", { x: cx, y: B + 20, "text-anchor": "middle" }, svg).textContent = gr.k;
    });
  }

  function ranges(svg, c) {
    const L = c.labelWidth || 120, R = 462, T = 6, rowH = 34;
    const xs = (v) => L + (v / c.max) * (R - L);
    const bottom = T + c.rows.length * rowH;
    c.ticks.forEach((v) => {
      el("line", { x1: xs(v), x2: xs(v), y1: T, y2: bottom, class: v === 0 ? "axis" : "grid-l" }, svg);
      el("text", { x: xs(v), y: bottom + 16, "text-anchor": "middle" }, svg).textContent = v + c.tickUnit;
    });
    c.rows.forEach((r, i) => {
      const y = T + i * rowH + 8, h = 16;
      el("text", { x: L - 10, y: y + 12, "text-anchor": "end" }, svg).textContent = r.k;
      const x1 = xs(r.a), w = Math.max(xs(r.b) - x1, 4);
      const valueText = r.label || `${fmt(r.a)}–${fmt(r.b)}${c.valueUnit}`;
      el("rect", { x: x1, y, width: w, height: h, rx: 4, fill: col(r.f ? "s2" : "s1"),
        "data-tip": `${r.k}: ${valueText} · ${c.flags[r.f]}`, tabindex: 0 }, svg);
      el("text", { x: x1 + w + 6, y: y + 12, class: "val" }, svg).textContent = valueText;
    });
  }

  function renderDial() {
    const g = document.getElementById("dialMarks");
    if (!g) return;
    const romans = ["I", "II", "III", "IV", "V", "VI", "VII", "VIII", "IX", "X", "XI", "XII", "XIII"];
    romans.forEach((r, i) => {
      const a = ((i + 1) / 13) * 2 * Math.PI - Math.PI / 2;
      const thirteen = r === "XIII";
      el("text", { x: (100 + 64 * Math.cos(a)).toFixed(1), y: (100 + 64 * Math.sin(a) + 3).toFixed(1), "text-anchor": "middle",
        "font-size": thirteen ? "12" : "9", fill: thirteen ? "var(--blood)" : "var(--ink-2)", "font-family": "Georgia, serif" }, g).textContent = r;
      el("line", { x1: (100 + 80 * Math.cos(a)).toFixed(1), y1: (100 + 80 * Math.sin(a)).toFixed(1),
        x2: (100 + 88 * Math.cos(a)).toFixed(1), y2: (100 + 88 * Math.sin(a)).toFixed(1), stroke: "var(--accent)", "stroke-width": "1.5" }, g);
    });
  }

  // ---------- Tooltips ----------
  function bindTooltips(root) {
    const tip = document.createElement("div");
    tip.className = "tip"; tip.hidden = true;
    document.body.appendChild(tip);
    const show = (e, t) => {
      tip.textContent = t.getAttribute("data-tip");
      tip.hidden = false;
      const r = t.getBoundingClientRect();
      const px = e && e.clientX != null ? e.clientX : r.left + r.width / 2;
      const py = e && e.clientY != null ? e.clientY : r.top;
      const tw = tip.offsetWidth;
      let left = px + 12; if (left + tw > window.innerWidth - 8) left = px - tw - 12;
      tip.style.left = Math.max(8, left) + "px";
      tip.style.top = Math.max(8, py - 36) + "px";
    };
    const hide = () => { tip.hidden = true; };
    $$("[data-tip]", root).forEach((n) => {
      n.addEventListener("mousemove", (e) => show(e, n));
      n.addEventListener("mouseleave", hide);
      n.addEventListener("focus", () => show(null, n));
      n.addEventListener("blur", hide);
    });
  }

  // ---------- Kommentare (GitHub Issues) ----------
  // Jeder Kommentar ist ein Issue mit Label; Antworten sind Issue-Kommentare; „Erledigt“ schließt das Issue.
  // Der Token steht nur im verschlüsselten Payload und bleibt in diesem Closure.
  const NAME_KEY = "th-comment-name";
  const META_RE = /<!--\s*th-comment\s+(\{[\s\S]*?\})\s*-->/;
  const TEXT_MARK = "<!-- th-text -->";
  const REPLY_RE = /<!--\s*th-reply\s+(\{[\s\S]*?\})\s*-->\s*/;
  const COMMENTABLE = ".card, .tile, figure.chart, .phase, tr, li, h2, h3, p, .loop .row";

  function initComments(cfg) {
    const api = (cfg.apiBase == null ? "https://api.github.com" : cfg.apiBase).replace(/\/$/, "");
    const repoPath = `/repos/${cfg.repo}`;
    const label = cfg.label || "website-kommentar";
    const headers = { Authorization: `Bearer ${cfg.token}`, Accept: "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28" };
    let threads = [];
    let showClosed = false;
    let picking = false;
    let target = null; // { el, view, path, quote } oder { view } für allgemeine Kommentare

    async function gh(method, path, body) {
      const res = await fetch(api + path, {
        method, credentials: "omit", cache: "no-store", referrerPolicy: "no-referrer",
        headers: body ? Object.assign({ "Content-Type": "application/json" }, headers) : headers,
        body: body ? JSON.stringify(body) : undefined,
      });
      if (res.status === 401) throw new Error("Der Kommentar-Token ist abgelaufen oder ungültig. Neu setzen mit: node site/deploy.mjs --set-token, dann neu deployen.");
      if (res.status === 403 || res.status === 404) throw new Error("GitHub verweigert den Zugriff (Issues-Recht fehlt oder Limit erreicht).");
      if (!res.ok) throw new Error(`GitHub antwortet mit Status ${res.status}.`);
      return res.status === 204 ? null : res.json();
    }

    // --- Stellen (Anker) ---
    const clean = (s) => String(s || "").replace(/\s+/g, " ").trim();
    const textOf = (el) => { const c = el.cloneNode(true); c.querySelectorAll(".c-badge").forEach((b) => b.remove()); return clean(c.textContent); };
    const quoteOf = (el) => textOf(el).slice(0, 140);
    function pathOf(el, view) {
      const parts = [];
      for (let n = el; n && n !== view; n = n.parentElement) {
        const p = n.parentElement;
        if (!p) return null;
        parts.unshift(Array.prototype.indexOf.call(p.children, n));
      }
      return parts.join(".");
    }
    function findAnchor(meta) {
      const view = $(`.view[data-view="${CSS.escape(meta.view || "")}"]`);
      if (!view || !meta.path) return null;
      let n = view;
      for (const i of String(meta.path).split(".").map(Number)) { n = n && n.children[i]; }
      const q = clean(meta.quote).slice(0, 40);
      if (n && textOf(n).startsWith(q)) return n;
      // Inhalt hat sich verschoben: über den zitierten Text suchen
      return $$(COMMENTABLE, view).find((el) => q && textOf(el).startsWith(q)) || null;
    }

    // --- Issues lesen/schreiben ---
    function parseIssue(is) {
      const body = is.body || "";
      let meta = {};
      const m = body.match(META_RE);
      if (m) { try { meta = JSON.parse(m[1]); } catch (_) { meta = {}; } }
      const i = body.indexOf(TEXT_MARK);
      const text = i >= 0 ? body.slice(i + TEXT_MARK.length).trim() : body.replace(META_RE, "").trim();
      return { number: is.number, url: is.html_url, open: is.state === "open", created: is.created_at,
        replies: is.comments || 0, author: meta.author || (is.user && is.user.login) || "?", view: meta.view || "",
        path: meta.path || "", quote: meta.quote || "", text };
    }
    function parseReply(c) {
      const body = c.body || "";
      const m = body.match(REPLY_RE);
      let author = (c.user && c.user.login) || "?";
      if (m) { try { author = JSON.parse(m[1]).author || author; } catch (_) { /* egal */ } }
      const i = body.indexOf(TEXT_MARK);
      return { author, created: c.created_at, text: (i >= 0 ? body.slice(i + TEXT_MARK.length) : body.replace(REPLY_RE, "")).trim() };
    }
    async function load() {
      const all = [];
      for (let page = 1; page <= 5; page += 1) {
        const batch = await gh("GET", `${repoPath}/issues?labels=${encodeURIComponent(label)}&state=all&per_page=100&page=${page}`);
        all.push(...batch.filter((x) => !x.pull_request));
        if (batch.length < 100) break;
      }
      threads = all.map(parseIssue);
    }
    function viewTitle(id) { const v = $(`.view[data-view="${CSS.escape(id)}"]`); return v ? v.dataset.title : id; }
    async function createThread(text, author) {
      const meta = { v: 1, view: target.view, path: target.path || "", quote: target.quote || "", author };
      const where = target.quote ? `„${target.quote.slice(0, 80)}${target.quote.length > 80 ? "…" : ""}“` : "ganze Seite";
      const title = `[Website] ${viewTitle(target.view)}: ${clean(text).slice(0, 60)}`;
      const body = `<!-- th-comment ${JSON.stringify(meta)} -->\n> **Seite:** ${viewTitle(target.view)} · **Stelle:** ${where}\n> **Von:** ${author}\n\n${TEXT_MARK}\n${text}`;
      await gh("POST", `${repoPath}/issues`, { title, body, labels: [label] });
    }
    const replyBody = (text, author) => `<!-- th-reply ${JSON.stringify({ author })} -->\n**${author}:**\n\n${TEXT_MARK}\n${text}`;

    // --- Oberfläche ---
    const btn = node("button", "btn ghost", "Kommentare");
    btn.type = "button";
    btn.setAttribute("aria-controls", "c-drawer");
    $(".top-actions").prepend(btn);

    const drawer = node("aside", "c-drawer");
    drawer.id = "c-drawer";
    drawer.hidden = true;
    drawer.setAttribute("aria-label", "Kommentare");
    drawer.innerHTML =
      '<div class="c-head"><strong id="c-title">Kommentare</strong><button class="btn ghost" type="button" id="c-close">Schließen</button></div>' +
      '<div class="c-tools"><button class="btn" type="button" id="c-pick">Stelle markieren</button>' +
      '<button class="btn ghost" type="button" id="c-general">Zur ganzen Seite</button>' +
      '<label class="gate-check" for="c-closed"><input type="checkbox" id="c-closed"> Erledigte zeigen</label></div>' +
      '<p class="note" id="c-hint">Mit „Stelle markieren“ eine Karte, Zeile oder Überschrift anklicken und kommentieren.</p>' +
      '<form id="c-form" class="c-form" hidden novalidate><div class="c-target" id="c-target"></div>' +
      '<label for="c-name">Dein Name</label><input id="c-name" maxlength="40" autocomplete="nickname">' +
      '<label for="c-text">Kommentar</label><textarea id="c-text" rows="4" maxlength="4000"></textarea>' +
      '<div class="file-actions"><button class="btn" type="submit" id="c-send">Senden</button><button class="btn ghost" type="button" id="c-cancel">Abbrechen</button></div></form>' +
      '<div class="gate-msg" id="c-msg" role="status" aria-live="polite"></div><div id="c-list"></div>';
    document.body.appendChild(drawer);
    $("#c-name").value = store.get("localStorage", NAME_KEY) || "";

    const msg = (t) => { $("#c-msg").textContent = t || ""; };
    const currentView = () => { const v = $(".view.active"); return v ? v.dataset.view : ""; };

    function openDrawer() { drawer.hidden = false; btn.setAttribute("aria-expanded", "true"); renderList(); }
    function closeDrawer() { drawer.hidden = true; btn.setAttribute("aria-expanded", "false"); stopPicking(); }
    btn.addEventListener("click", () => (drawer.hidden ? openDrawer() : closeDrawer()));
    $("#c-close").addEventListener("click", closeDrawer);
    $("#c-closed").addEventListener("change", (e) => { showClosed = e.target.checked; renderList(); });

    // Stelle auswählen
    let hoverEl = null;
    function onHover(e) {
      const el = e.target.closest && e.target.closest(COMMENTABLE);
      if (hoverEl && hoverEl !== el) hoverEl.classList.remove("c-hover");
      hoverEl = el && el.closest(".view.active") && !el.closest(".c-drawer") ? el : null;
      if (hoverEl) hoverEl.classList.add("c-hover");
    }
    function onPick(e) {
      if (e.target.closest(".c-drawer") || e.target.closest(".sidenav") || e.target.closest(".mobilebar") || e.target.closest(".c-pickbar")) return;
      const el = e.target.closest(COMMENTABLE);
      const view = el && el.closest(".view.active");
      if (!el || !view) return;
      e.preventDefault(); e.stopPropagation();
      stopPicking();
      showForm({ el, view: view.dataset.view, path: pathOf(el, view), quote: quoteOf(el) });
    }
    // Hinweisbalken während des Markierens; das Panel klappt weg, damit die Seite frei ist.
    const pickbar = node("div", "c-pickbar");
    pickbar.hidden = true;
    pickbar.setAttribute("role", "status");
    pickbar.append(node("span", null, "Klicke auf die Stelle, die du kommentieren willst."));
    const pickCancel = node("button", null, "Abbrechen");
    pickCancel.type = "button";
    pickbar.appendChild(pickCancel);
    document.body.appendChild(pickbar);
    pickCancel.addEventListener("click", (e) => { e.stopPropagation(); stopPicking(); openDrawer(); });
    function startPicking() {
      picking = true; document.body.classList.add("c-picking"); $("#c-pick").textContent = "Klicke auf eine Stelle …";
      drawer.hidden = true; pickbar.hidden = false;
      document.addEventListener("mouseover", onHover, true); document.addEventListener("click", onPick, true);
    }
    function stopPicking() {
      if (!picking) return;
      picking = false; document.body.classList.remove("c-picking"); $("#c-pick").textContent = "Stelle markieren";
      pickbar.hidden = true;
      document.removeEventListener("mouseover", onHover, true); document.removeEventListener("click", onPick, true);
      if (hoverEl) { hoverEl.classList.remove("c-hover"); hoverEl = null; }
    }
    $("#c-pick").addEventListener("click", () => (picking ? stopPicking() : startPicking()));
    $("#c-general").addEventListener("click", () => { stopPicking(); showForm({ view: currentView() }); });
    document.addEventListener("keydown", (e) => { if (e.key === "Escape" && picking) { stopPicking(); openDrawer(); } });

    function showForm(t) {
      target = t;
      $$(".c-selected").forEach((x) => x.classList.remove("c-selected"));
      if (t.el) t.el.classList.add("c-selected");
      $("#c-target").textContent = t.quote ? `Zu: „${t.quote}${t.quote.length >= 140 ? "…" : ""}“` : `Zur ganzen Seite: ${viewTitle(t.view)}`;
      $("#c-form").hidden = false;
      openDrawer();
      ($("#c-name").value ? $("#c-text") : $("#c-name")).focus();
    }
    function hideForm() { $("#c-form").hidden = true; $("#c-text").value = ""; target = null; $$(".c-selected").forEach((x) => x.classList.remove("c-selected")); }
    $("#c-cancel").addEventListener("click", hideForm);
    $("#c-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const author = clean($("#c-name").value);
      const text = $("#c-text").value.trim();
      if (!author) { msg("Bitte deinen Namen angeben."); $("#c-name").focus(); return; }
      if (!text) { msg("Bitte einen Kommentar schreiben."); $("#c-text").focus(); return; }
      store.set("localStorage", NAME_KEY, author);
      $("#c-send").disabled = true; msg("Sende …");
      try { await createThread(text, author); hideForm(); msg("Kommentar gespeichert."); await refresh(); }
      catch (err) { msg(err.message); }
      finally { $("#c-send").disabled = false; }
    });

    // Liste, Antworten, Erledigt
    function fmtDate(iso) { try { return new Date(iso).toLocaleString("de-DE", { dateStyle: "short", timeStyle: "short" }); } catch (_) { return ""; } }
    function renderList() {
      const list = $("#c-list");
      list.textContent = "";
      const view = currentView();
      $("#c-title").textContent = `Kommentare · ${viewTitle(view)}`;
      const items = threads.filter((t) => t.view === view && (showClosed || t.open));
      if (!items.length) { list.appendChild(node("p", "note", showClosed ? "Keine Kommentare auf dieser Seite." : "Keine offenen Kommentare auf dieser Seite.")); return; }
      items.forEach((t) => list.appendChild(threadCard(t)));
    }
    function threadCard(t) {
      const card = node("div", "c-thread" + (t.open ? "" : " c-done"));
      card.id = `c-thread-${t.number}`;
      if (t.quote) {
        const q = node("button", "c-quote", `„${t.quote}${t.quote.length >= 140 ? "…" : ""}“`);
        q.type = "button";
        q.title = "Zur Stelle springen";
        q.addEventListener("click", () => {
          const el = findAnchor(t);
          if (!el) { msg("Diese Stelle gibt es so nicht mehr (Inhalt geändert)."); return; }
          el.scrollIntoView({ block: "center" });
          el.classList.add("c-flash"); setTimeout(() => el.classList.remove("c-flash"), 1600);
        });
        card.appendChild(q);
      } else {
        card.appendChild(node("div", "note", "Zur ganzen Seite"));
      }
      card.appendChild(node("div", "c-meta", `${t.author} · ${fmtDate(t.created)} · #${t.number}${t.open ? "" : " · erledigt"}`));
      card.appendChild(node("p", "c-text", t.text));
      const replies = node("div", "c-replies");
      const actions = node("div", "file-actions");
      const showReplies = node("button", "btn ghost", t.replies ? `Antworten (${t.replies})` : "Antworten");
      showReplies.type = "button";
      showReplies.addEventListener("click", async () => {
        if (!replies.hidden && replies.dataset.loaded) { replies.hidden = true; return; }
        replies.hidden = false; replies.textContent = "Lade …";
        try {
          const list = (await gh("GET", `${repoPath}/issues/${t.number}/comments?per_page=100`)).map(parseReply);
          replies.textContent = "";
          list.forEach((r) => {
            const item = node("div", "c-reply");
            item.appendChild(node("div", "c-meta", `${r.author} · ${fmtDate(r.created)}`));
            item.appendChild(node("p", "c-text", r.text));
            replies.appendChild(item);
          });
          replies.appendChild(replyForm(t));
          replies.dataset.loaded = "1";
        } catch (err) { replies.textContent = err.message; }
      });
      const toggle = node("button", "btn ghost", t.open ? "Erledigt" : "Wieder öffnen");
      toggle.type = "button";
      toggle.addEventListener("click", async () => {
        toggle.disabled = true;
        try {
          await gh("PATCH", `${repoPath}/issues/${t.number}`, t.open ? { state: "closed", state_reason: "completed" } : { state: "open" });
          await refresh();
        } catch (err) { msg(err.message); toggle.disabled = false; }
      });
      const link = node("a", "c-link", "Auf GitHub");
      link.href = t.url; link.target = "_blank"; link.rel = "noopener noreferrer";
      actions.append(showReplies, toggle, link);
      replies.hidden = true;
      card.append(actions, replies);
      return card;
    }
    function replyForm(t) {
      const form = node("form", "c-form c-reply-form");
      form.noValidate = true;
      const ta = node("textarea"); ta.rows = 3; ta.maxLength = 4000; ta.setAttribute("aria-label", "Antwort");
      const send = node("button", "btn", "Antworten"); send.type = "submit";
      form.append(ta, send);
      form.addEventListener("submit", async (e) => {
        e.preventDefault();
        const author = clean($("#c-name").value) || store.get("localStorage", NAME_KEY);
        const text = ta.value.trim();
        if (!author) { msg("Bitte oben deinen Namen eintragen (Feld erscheint bei „Zur ganzen Seite“)."); return; }
        if (!text) return;
        send.disabled = true;
        try { await gh("POST", `${repoPath}/issues/${t.number}/comments`, { body: replyBody(text, author) }); msg("Antwort gespeichert."); await refresh(); openThread(t.number); }
        catch (err) { msg(err.message); send.disabled = false; }
      });
      return form;
    }
    function openThread(number) {
      const card = $(`#c-thread-${number}`);
      if (!card) return;
      card.scrollIntoView({ block: "nearest" });
      const b = $(".file-actions .btn", card);
      if (b) b.click();
    }

    // Markierungen an den Stellen und Zähler in der Navigation
    function renderMarkers() {
      $$(".c-badge").forEach((b) => b.remove());
      $$(".c-marked").forEach((el) => el.classList.remove("c-marked"));
      const perEl = new Map();
      threads.filter((t) => t.open && t.path).forEach((t) => {
        const el = findAnchor(t);
        if (!el) return;
        if (!perEl.has(el)) perEl.set(el, []);
        perEl.get(el).push(t);
      });
      perEl.forEach((list, el) => {
        el.classList.add("c-marked");
        const b = node("button", "c-badge", String(list.length));
        b.type = "button";
        b.title = `${list.length} offene${list.length === 1 ? "r" : ""} Kommentar${list.length === 1 ? "" : "e"}`;
        b.addEventListener("click", (e) => { e.stopPropagation(); openDrawer(); openThread(list[0].number); });
        (el.tagName === "TR" ? el.cells[0] || el : el).appendChild(b);
      });
      $$("#nav a").forEach((a) => {
        const id = a.getAttribute("href").slice(1);
        const n = threads.filter((t) => t.open && t.view === id).length;
        let c = $(".c-count", a);
        if (!n) { if (c) c.remove(); return; }
        if (!c) { c = node("span", "c-count"); a.appendChild(c); }
        c.textContent = String(n);
      });
      const total = threads.filter((t) => t.open).length;
      btn.textContent = total ? `Kommentare (${total})` : "Kommentare";
    }

    async function refresh() {
      try { await load(); renderMarkers(); if (!drawer.hidden) renderList(); }
      catch (err) { msg(err.message); btn.textContent = "Kommentare (!)"; }
    }
    window.addEventListener("hashchange", () => { if (!drawer.hidden) renderList(); hideForm(); });
    refresh();
  }

  // ---------- Start ----------
  async function init() {
    const form = $("#gate-form");
    const msg = $("#gate-msg");
    if (!window.crypto || !crypto.subtle) {
      msg.textContent = "Dieser Browser unterstützt die nötige Verschlüsselung nicht (HTTPS und ein aktueller Browser sind nötig).";
      $("#unlock").disabled = true;
      return;
    }
    try {
      payload = await fetchPayload();
    } catch (err) {
      msg.textContent = err.message;
      $("#unlock").disabled = true;
      return;
    }
    if (await tryStoredKey()) return;
    form.addEventListener("submit", onSubmit);
    $("#pw").focus();
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init);
  else init();
})();
