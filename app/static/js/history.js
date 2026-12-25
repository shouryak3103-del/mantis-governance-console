/* Reports archive with client-side filtering. */
(function () {
  "use strict";
  const { el, api, date, $, skeleton } = window.M;

  const gradeClass = (grade) =>
    ({ A: "ok", B: "ok", C: "medium", D: "high", F: "critical" }[grade] || "info");

  let scans = [];

  function table(rows) {
    if (!rows.length) {
      return el("div", { class: "empty" },
        el("div", { style: { marginBottom: "10px" }, text: "Nothing matches." }),
        el("a", { class: "btn btn-lime btn-sm", href: "/app/scan", text: "Run an assessment" }));
    }
    return el("table", { class: "table rows-in" },
      el("thead", {}, el("tr", {},
        el("th", { text: "When" }), el("th", { text: "Target" }), el("th", { text: "Organisation" }),
        el("th", { text: "Grade" }), el("th", { text: "Risk" }), el("th", { text: "" }))),
      el("tbody", {}, ...rows.map((scan) =>
        el("tr", {},
          el("td", { class: "mono faint", style: { fontSize: "11px" }, text: date(scan.created_at) }),
          el("td", {}, el("b", { text: scan.host })),
          el("td", { class: "small", text: scan.company || "—" }),
          el("td", {}, el("span", { class: "tag " + gradeClass(scan.posture_grade), text: scan.posture_grade || "—" })),
          el("td", {}, el("span", { class: "mono", text: Math.round(scan.risk_score) }),
            el("div", { class: "meter", style: { width: "70px", marginTop: "4px" } },
              el("i", { style: { width: Math.min(100, scan.risk_score) + "%", background: scan.risk_score >= 70 ? "var(--red)" : scan.risk_score >= 45 ? "var(--orange)" : scan.risk_score >= 25 ? "var(--amber)" : "var(--green)" } }))),
          el("td", {}, el("a", { class: "btn btn-ghost btn-sm", href: "/app/verdict?id=" + scan.id, text: "Open" })))))
    );
  }

  function paint() {
    const term = ($("#filter").value || "").trim().toLowerCase();
    const rows = term
      ? scans.filter((s) => (s.host + " " + (s.company || "")).toLowerCase().includes(term))
      : scans;
    $("#history").replaceChildren(table(rows));
  }

  async function boot() {
    await window.M.mountShell({ active: "/app/history", title: "Reports", sub: "Every assessment you have run" });
    $("#history").replaceChildren(
      el("div", { class: "panel-body" }, ...skeleton.rows(4)),
      el("div", { class: "panel-body" }, skeleton.line("w40")));
    try {
      scans = await api("/api/scans?limit=100").then((d) => d.scans);
    } catch (err) {
      $("#history").replaceChildren(el("div", { class: "empty", text: err.message }));
      return;
    }
    paint();
    $("#filter").addEventListener("input", paint);
  }

  boot();
})();
