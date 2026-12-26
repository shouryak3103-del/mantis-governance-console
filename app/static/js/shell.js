/* MANTIS shared shell: DOM helpers, API client, sidebar/topbar, toasts. */
(function () {
  "use strict";

  const $ = (sel, root) => (root || document).querySelector(sel);
  const $$ = (sel, root) => Array.from((root || document).querySelectorAll(sel));

  function el(tag, props, ...children) {
    const node = document.createElement(tag);
    const p = props || {};
    for (const key of Object.keys(p)) {
      const value = p[key];
      if (value === null || value === undefined || value === false) continue;
      if (key === "class") node.className = value;
      else if (key === "style" && typeof value === "object") Object.assign(node.style, value);
      else if (key === "html") node.innerHTML = value;
      else if (key === "text") node.textContent = value;
      else if (key.startsWith("on") && typeof value === "function") node.addEventListener(key.slice(2), value);
      else if (key === "dataset") Object.assign(node.dataset, value);
      else node.setAttribute(key, value === true ? "" : value);
    }
    for (const child of children.flat(9)) {
      if (child === null || child === undefined || child === false) continue;
      node.append(child.nodeType ? child : document.createTextNode(String(child)));
    }
    return node;
  }

  async function api(path, opts) {
    const options = Object.assign({ credentials: "same-origin", headers: {} }, opts || {});
    if (options.body && typeof options.body !== "string") {
      options.headers["Content-Type"] = "application/json";
      options.body = JSON.stringify(options.body);
    }
    const res = await fetch(path, options);
    if (res.status === 401) {
      location.href = "/login";
      throw new Error("Sign in to continue.");
    }
    const type = res.headers.get("content-type") || "";
    const data = type.includes("json") ? await res.json() : await res.text();
    if (!res.ok) {
      const message = (data && data.detail) || (typeof data === "string" && data) || `Request failed (${res.status})`;
      throw new Error(message);
    }
    return data;
  }

  function toastHost() {
    let host = $(".toasts");
    if (!host) {
      host = el("div", { class: "toasts", role: "status", "aria-live": "polite" });
      document.body.append(host);
    }
    return host;
  }

  const TOAST_GLYPH = { ok: "✓", bad: "!", "": "·" };

  function toast(message, kind) {
    const host = toastHost();
    let closed = false;
    const dismiss = () => {
      if (closed) return;
      closed = true;
      node.classList.add("leaving");
      setTimeout(() => node.remove(), 200);
    };
    const node = el("div", { class: "toast " + (kind || "") },
      el("span", { class: "toast-ico mono", style: { fontWeight: "700", textAlign: "center" }, text: TOAST_GLYPH[kind || ""] }),
      el("div", { class: "toast-msg", text: message }),
      el("button", { class: "toast-x", type: "button", "aria-label": "Dismiss", text: "×", onclick: dismiss }),
      el("div", { class: "toast-timer" }));
    host.append(node);
    while (host.children.length > 4) host.firstElementChild.remove();
    setTimeout(dismiss, 3800);
    return node;
  }

  /* Count a number up into `node`. Respects reduced-motion and non-finite input. */
  function countUp(node, target, options) {
    const opts = options || {};
    const decimals = opts.decimals || 0;
    const fmt = (value) => value.toFixed(decimals);
    const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (reduced || !Number.isFinite(target) || target === 0) {
      node.textContent = Number.isFinite(target) ? fmt(target) : String(opts.fallback ?? "—");
      return;
    }
    const duration = opts.duration || 620;
    const start = performance.now();
    const frame = (now) => {
      const t = Math.min(1, (now - start) / duration);
      node.textContent = fmt(target * (1 - Math.pow(1 - t, 3)));
      if (t < 1) requestAnimationFrame(frame);
    };
    requestAnimationFrame(frame);
  }

  const skeleton = {
    line: (width) => el("div", { class: "sk sk-line " + (width || "w80") }),
    num: () => el("div", { class: "sk sk-num" }),
    row: () => el("div", { class: "sk sk-row" }),
    rows: (count) => Array.from({ length: count || 3 }, () => skeleton.row()),
  };

  /* Give the page body a single entrance gesture: children rise in sequence. */
  function enterPage(root) {
    const host = root || $(".content") || $(".auth-panel") || $(".tut-stage");
    if (!host || host.dataset.entered) return;
    host.dataset.entered = "1";
    host.classList.add("enter-stagger");
  }

  /* Reveal sections as they scroll into view. Content stays visible without JS. */
  function revealOnScroll(root) {
    const nodes = $$(".reveal", root || document);
    if (!nodes.length) return;
    if (!("IntersectionObserver" in window)) {
      nodes.forEach((node) => node.classList.add("in"));
      return;
    }
    const observer = new IntersectionObserver((entries) => {
      entries.forEach((entry) => {
        if (!entry.isIntersecting) return;
        entry.target.classList.add("in");
        observer.unobserve(entry.target);
      });
    }, { rootMargin: "0px 0px -8% 0px", threshold: 0.08 });
    nodes.forEach((node) => observer.observe(node));
  }

  /* ---------------------------------------------------------- command palette */
  const COMMANDS = [
    { label: "Overview", hint: "Console", href: "/app" },
    { label: "New assessment", hint: "Run a scan", href: "/app/scan" },
    { label: "Sentinel", hint: "Monitor companies", href: "/app/sentinel" },
    { label: "Reports", hint: "Archive", href: "/app/history" },
    { label: "Audit log", hint: "Activity", href: "/app/audit" },
    { label: "Settings", hint: "Account", href: "/app/settings" },
    { label: "Replay the walkthrough", hint: "Tutorial", href: "/tutorial?replay=1" },
    { label: "Sign out", hint: "Session", action: "signout" },
  ];

  let palette = null;

  function closePalette() {
    if (!palette) return;
    palette.remove();
    palette = null;
    document.removeEventListener("keydown", paletteEscape, true);
  }

  function paletteEscape(event) {
    if (event.key === "Escape") {
      event.preventDefault();
      closePalette();
    }
  }

  function openPalette() {
    if (palette) return;
    let active = 0;
    let matches = COMMANDS.slice();

    const list = el("div", { class: "palette-list", role: "listbox" });
    const input = el("input", {
      class: "palette-input",
      placeholder: "Jump to a page or run an action…",
      "aria-label": "Command palette",
      autocomplete: "off",
      spellcheck: "false",
    });
    const box = el("div", { class: "palette-box" },
      input,
      list,
      el("div", { class: "palette-foot" },
        el("span", {}, el("span", { class: "kbd", text: "↑↓" }), " move"),
        el("span", {}, el("span", { class: "kbd", text: "↵" }), " open"),
        el("span", {}, el("span", { class: "kbd", text: "esc" }), " close")));

    const run = (command) => {
      if (!command) return;
      closePalette();
      if (command.action === "signout") {
        api("/api/auth/logout", { method: "POST" }).finally(() => (location.href = "/"));
        return;
      }
      location.href = command.href;
    };

    // Highlight is toggled in place. Re-rendering on hover would detach the node under
    // the pointer, and the browser then drops the click that was about to fire.
    const syncActive = () => {
      Array.from(list.children).forEach((node, i) => {
        if (node.classList.contains("palette-item")) node.classList.toggle("on", i === active);
      });
    };

    const paint = () => {
      list.replaceChildren();
      if (!matches.length) {
        list.append(el("div", { class: "palette-empty", text: "Nothing matches that." }));
        return;
      }
      matches.forEach((command, i) => {
        list.append(el("div", {
          class: "palette-item" + (i === active ? " on" : ""),
          role: "option",
          onclick: () => run(command),
          onmouseenter: () => { active = i; syncActive(); },
        },
          el("span", { text: command.label }),
          el("div", { class: "spacer" }),
          el("span", { class: "k", text: command.hint })));
      });
    };

    const filter = () => {
      const term = input.value.trim().toLowerCase();
      matches = COMMANDS.filter((c) => (c.label + " " + c.hint).toLowerCase().includes(term));
      active = 0;
      paint();
    };

    input.addEventListener("input", filter);
    input.addEventListener("keydown", (event) => {
      if (event.key === "ArrowDown") {
        event.preventDefault();
        active = (active + 1) % Math.max(1, matches.length);
        syncActive();
      } else if (event.key === "ArrowUp") {
        event.preventDefault();
        active = (active - 1 + matches.length) % Math.max(1, matches.length);
        syncActive();
      } else if (event.key === "Enter") {
        event.preventDefault();
        run(matches[active]);
      }
      // Keep arrows and space away from page-level shortcuts (the tutorial listens on document).
      event.stopPropagation();
    });

    palette = el("div", {
      class: "palette",
      onclick: (event) => { if (event.target === palette) closePalette(); },
    }, box);
    document.addEventListener("keydown", paletteEscape, true);
    document.body.append(palette);
    paint();
    input.focus();
  }

  function paletteShortcut(event) {
    if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k") {
      event.preventDefault();
      palette ? closePalette() : openPalette();
    }
  }
  document.addEventListener("keydown", paletteShortcut);

  const time = (ts) =>
    new Date(ts * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });
  const date = (ts) =>
    new Date(ts * 1000).toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });

  const initials = (name) =>
    (name || "?")
      .trim()
      .split(/\s+/)
      .slice(0, 2)
      .map((w) => w[0])
      .join("")
      .toUpperCase() || "?";

  const providerLabel = { openrouter: "OpenRouter", groq: "Groq", gemini: "Gemini" };

  const NAV = [
    { href: "/app", label: "Overview", icon: "M3 12h4l3-7 4 14 3-7h4" },
    { href: "/app/scan", label: "New assessment", icon: "M12 3v18M3 12h18" },
    { href: "/app/sentinel", label: "Sentinel", icon: "M12 3l8 4v5c0 5-3.5 8-8 9-4.5-1-8-4-8-9V7z" },
    { href: "/app/history", label: "Reports", icon: "M4 5h16M4 12h16M4 19h10" },
    { href: "/app/audit", label: "Audit log", icon: "M5 4h14v16l-7-4-7 4z" },
    { href: "/app/settings", label: "Settings", icon: "M12 15a3 3 0 100-6 3 3 0 000 6zM4 12h2m12 0h2M12 4v2m0 12v2" },
    { href: "/tutorial", label: "How it works", icon: "M12 3l9 5-9 5-9-5 9-5zm9 9l-9 5-9-5" },
  ];

  function navIcon(path) {
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("fill", "none");
    svg.setAttribute("stroke", "currentColor");
    svg.setAttribute("stroke-width", "1.8");
    svg.setAttribute("stroke-linecap", "round");
    svg.setAttribute("stroke-linejoin", "round");
    const p = document.createElementNS("http://www.w3.org/2000/svg", "path");
    p.setAttribute("d", path);
    svg.append(p);
    return svg;
  }

  async function mountShell(options) {
    const opts = options || {};
    const user = await api("/api/auth/me").then((d) => d.user).catch(() => null);
    if (!user) return null;

    const sidebar = $("#shell-sidebar");
    if (sidebar) {
      sidebar.className = "sidebar";
      sidebar.append(
        el("a", { class: "brand", href: "/app" },
          el("img", { src: "/static/img/logo.svg", alt: "", width: 30, height: 30 }),
          el("div", {},
            el("div", { class: "brand-word", text: "MANTIS" }),
            el("div", { class: "brand-sub", text: "Governance console" }))),
        el("div", { class: "nav" },
          el("div", { class: "nav-label", text: "Workspace" }),
          ...NAV.map((item, i) =>
            el("a", {
              class: "nav-item" + (item.href === opts.active ? " active" : ""),
              href: item.href,
            },
              el("span", { class: "nav-num", text: String(i + 1).padStart(2, "0") }),
              navIcon(item.icon),
              el("span", { text: item.label })))),
        el("div", { class: "sidebar-foot" },
          el("div", { class: "user-chip" },
            el("div", { class: "avatar", text: initials(user.name || user.email) }),
            el("div", { class: "user-meta" },
              el("div", { class: "user-name", text: user.name || "Operator" }),
              el("div", { class: "user-mail", text: user.email }))),
          el("button", {
            class: "btn btn-ghost btn-sm btn-block",
            style: { marginTop: "8px" },
            text: "Sign out",
            onclick: async () => {
              await api("/api/auth/logout", { method: "POST" });
              location.href = "/";
            },
          }))
      );
    }

    const topbar = $("#shell-topbar");
    if (topbar) {
      topbar.className = "topbar";
      topbar.append(
        el("div", {},
          el("h1", { text: opts.title || "Overview" }),
          el("div", { class: "sub", text: opts.sub || "" })),
        el("div", { class: "spacer" }),
        el("button", {
          class: "btn btn-ghost btn-sm palette-trigger",
          type: "button",
          title: "Search pages and actions",
          onclick: () => openPalette(),
        },
          el("span", { class: "mono", style: { fontSize: "10px", letterSpacing: "0.1em" }, text: "⌘K" })),
        el("div", { class: "prov-pills", id: "prov-pills", style: { display: "flex", gap: "6px" } })
      );
      loadProviders();
    }

    enterPage();
    return user;
  }

  async function loadProviders() {
    const host = $("#prov-pills");
    if (!host) return;
    try {
      const health = await api("/api/health");
      host.replaceChildren(
        ...Object.keys(health.providers).map((name) => {
          const p = health.providers[name];
          const st = providerState(p);
          return el("span", {
            class: "tag " + st.cls,
            title: (providerLabel[name] || name) + ": " + st.label + (p.reason ? " — " + p.reason : ""),
            style: { textTransform: "none", letterSpacing: "0.02em", fontSize: "10px" },
          },
            el("i", { class: "dot" + (st.pulse ? " pulse" : ""), style: { background: "currentColor" } }),
            providerLabel[name] || name);
        })
      );
    } catch (_) {
      /* provider strip is decorative; failures are shown on the scan page */
    }
  }

  window.M = {
    $, $$, el, api, toast, time, date, initials, mountShell, loadProviders, providerLabel,
    countUp, skeleton, enterPage, openPalette, revealOnScroll,
  };
})();

// Provider health comes back as {configured, available, reason}. A provider that answers only
// for free models is "limited", not "reachable" — the distinction is the whole point of the probe.
function providerState(p) {
  if (!p || !p.configured) return { label: "no key", cls: "info", pulse: false };
  if (!p.available) return { label: "unavailable", cls: "info", pulse: false };
  if (/no credit|quota|rate limit/i.test(p.reason || "")) return { label: "limited", cls: "medium", pulse: false };
  return { label: "reachable", cls: "live", pulse: true };
}
window.providerState = providerState;
