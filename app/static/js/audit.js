/* Audit trail viewer. */
(function () {
  "use strict";
  const { el, api, date, $ } = window.M;

  const TONE = {
    scan_complete: "ok", scan_authorized: "ok", login: "ok", account_created: "ok", startup: "info",
    scan_error: "critical", login_failed: "high", scan_cancelled: "medium", seed: "info",
  };

  async function load() {
    const host = $("#audit");
    try {
      const rows = await api("/api/audit?limit=200").then((d) => d.audit);
      if (!rows.length) {
        host.replaceChildren(el("div", { class: "empty", text: "No events recorded yet." }));
        return;
      }
      host.replaceChildren(
        el("table", { class: "table" },
          el("thead", {}, el("tr", {},
            el("th", { text: "Time" }), el("th", { text: "Action" }),
            el("th", { text: "Target" }), el("th", { text: "Detail" }))),
          el("tbody", {}, ...rows.map((row) =>
            el("tr", {},
              el("td", { class: "mono faint", style: { fontSize: "11px", whiteSpace: "nowrap" }, text: date(row.ts) }),
              el("td", {}, el("span", { class: "tag " + (TONE[row.action] || "info"), text: row.action })),
              el("td", { class: "mono", style: { fontSize: "11.5px" }, text: row.target || "—" }),
              el("td", { class: "tiny", text: row.detail || "" })))))
      );
    } catch (err) {
      host.replaceChildren(el("div", { class: "empty", text: err.message }));
    }
  }

  async function boot() {
    await window.M.mountShell({ active: "/app/audit", title: "Audit log", sub: "Append-only record" });
    await load();
    $("#refresh").addEventListener("click", load);
  }

  boot();
})();
