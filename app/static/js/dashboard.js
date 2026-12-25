/* Dashboard: stats, recent reports, provider state. */
(function () {
  "use strict";
  const { el, api, date, $, countUp, skeleton } = window.M;

  const gradeClass = (grade) =>
    ({ A: "ok", B: "ok", C: "medium", D: "high", F: "critical" }[grade] || "info");

  function statTile(label, value, foot, options) {
    const opts = options || {};
    const num = el("span", { text: "" });
    const tile = el("div", { class: "stat" },
      el("div", { class: "stat-label", text: label }),
      el("div", { class: "stat-value" }, num, opts.suffix ? el("small", { text: opts.suffix }) : null),
      foot ? el("div", { class: "stat-foot", text: foot }) : null);
    if (typeof value === "number") countUp(num, value, { decimals: opts.decimals || 0 });
    else num.textContent = String(value);
    return tile;
  }

  function statSkeleton(label) {
    return el("div", { class: "stat" },
      el("div", { class: "stat-label", text: label }),
      skeleton.num());
  }

  async function boot() {
    const user = await window.M.mountShell({
      active: "/app",
      title: "Overview",
      sub: "Your assessment workspace",
    });
    if (!user) return;

    const hour = new Date().getHours();
    const salutation = hour < 12 ? "Good morning" : hour < 18 ? "Good afternoon" : "Good evening";
    $("#greeting").textContent = salutation + ", " + (user.name || user.email.split("@")[0]);

    $("#stat-row").replaceChildren(
      statSkeleton("Assessments"), statSkeleton("Mean risk"),
      statSkeleton("Highest risk"), statSkeleton("At high risk"));
    $("#recent").replaceChildren(...skeleton.rows(3));

    let stats = { scans: 0, avg_risk: 0, worst: null, critical_targets: 0 };
    try {
      stats = await api("/api/stats");
    } catch (_) {
      /* keep zeroed tiles */
    }

    $("#stat-row").replaceChildren(
      statTile("Assessments", stats.scans, "Completed runs"),
      statTile("Mean risk", stats.scans ? Math.round(stats.avg_risk * 10) / 10 : "—", "0–100, lower is better",
        { decimals: 1 }),
      statTile("Highest risk", stats.worst ? Math.round(stats.worst.risk_score) : "—",
        stats.worst ? stats.worst.host : "No runs yet"),
      statTile("At high risk", stats.critical_targets, "Score ≥ 60")
    );

    const scans = await api("/api/scans?limit=6").then((d) => d.scans).catch(() => []);
    const host = $("#recent");
    if (!scans.length) {
      host.replaceChildren(
        el("div", { class: "empty" },
          el("div", { style: { marginBottom: "10px", color: "var(--ink-70)" }, text: "No assessments yet." }),
          el("a", { class: "btn btn-lime btn-sm", href: "/app/scan", text: "Run the first one" }))
      );
    } else {
      host.replaceChildren(
        el("table", { class: "table rows-in" },
          el("thead", {}, el("tr", {},
            el("th", { text: "When" }), el("th", { text: "Target" }),
            el("th", { text: "Grade" }), el("th", { text: "Risk" }), el("th", { text: "" }))),
          el("tbody", {}, ...scans.map((scan) =>
            el("tr", {},
              el("td", { class: "mono faint", style: { fontSize: "11px" }, text: date(scan.created_at) }),
              el("td", {}, el("b", { text: scan.host }),
                scan.company ? el("div", { class: "tiny", text: scan.company }) : null),
              el("td", {}, el("span", { class: "tag " + gradeClass(scan.posture_grade), text: scan.posture_grade || "—" })),
              el("td", { class: "mono", text: Math.round(scan.risk_score) }),
              el("td", {}, el("a", { class: "btn btn-ghost btn-sm", href: "/app/verdict?id=" + scan.id, text: "Open" }))))))
      );
    }

    const providerHost = $("#providers");
    try {
      const health = await api("/api/health");
      providerHost.replaceChildren(
        ...Object.entries(health.providers).map(([name, p]) =>
          el("div", { style: { padding: "12px 16px", borderBottom: "1px solid var(--line)" } },
            el("div", { style: { display: "flex", alignItems: "center", gap: "8px" } },
              el("b", { style: { fontSize: "13px", textTransform: "capitalize" }, text: name }),
              el("div", { class: "spacer" }),
              (() => { const st = providerState(p); return el("span", { class: "tag " + st.cls },
                el("i", { class: "dot" + (st.pulse ? " pulse" : "") }), st.label); })()),
            el("div", { class: "tiny", style: { marginTop: "5px", lineHeight: "1.5" }, text: p.reason || "" })))
      );
    } catch (err) {
      providerHost.replaceChildren(el("div", { class: "empty", text: err.message }));
    }
  }

  boot();
})();
