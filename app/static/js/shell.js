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

  function toast(message, kind) {
    const node = el("div", { class: "toast " + (kind || ""), text: message });
    document.body.append(node);
    setTimeout(() => {
      node.style.opacity = "0";
      node.style.transition = "opacity .25s";
      setTimeout(() => node.remove(), 260);
    }, 3200);
  }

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
        el("div", { class: "prov-pills", id: "prov-pills", style: { display: "flex", gap: "6px" } })
      );
      loadProviders();
    }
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

  window.M = { $, $$, el, api, toast, time, date, initials, mountShell, loadProviders, providerLabel };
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
