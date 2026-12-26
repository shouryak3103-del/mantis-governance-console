/* Report renderer: gauge, radar, corroborated findings, plan, council, QC, evidence. */
(function () {
  "use strict";
  const { el, api, date, $, countUp } = window.M;

  const SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  const PROVIDER_BADGE = { gemini: "GM", openrouter: "OR", groq: "GQ" };
  const shortModel = (name) => String(name || "").replace(/^gemini\s+/i, "");
  const RISK_COLOR = { critical: "#d92d20", high: "#ff6a1a", medium: "#f5a524", low: "#2f4bff", info: "#6b6b72" };

  const RADAR_SHORT = [
    ["governance", "GOV"], ["privacy", "PRIV"], ["application", "APP"],
    ["infrastructure", "INFRA"], ["supply", "SUPPLY"],
  ];
  const shortAxis = (key) => {
    const lower = key.toLowerCase();
    const hit = RADAR_SHORT.find(([needle]) => lower.includes(needle));
    return hit ? hit[1] : key.slice(0, 6).toUpperCase();
  };

  const scoreColor = (score) =>
    score >= 70 ? "#d92d20" : score >= 45 ? "#ff6a1a" : score >= 25 ? "#f5a524" : "#12805c";

  function prep(canvas) {
    const box = canvas.getBoundingClientRect();
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    const size = Math.max(box.width, 120);
    canvas.width = Math.round(size * dpr);
    canvas.height = Math.round(size * dpr);
    const ctx = canvas.getContext("2d");
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    return { ctx, size };
  }

  function drawGauge(canvas, score) {
    const { ctx, size } = prep(canvas);
    const cx = size / 2;
    const cy = size / 2;
    const r = size * 0.38;
    const start = Math.PI * 0.75;
    const sweep = Math.PI * 1.5;
    const value = Math.max(0, Math.min(100, score));

    ctx.lineWidth = size * 0.075;
    ctx.lineCap = "butt";
    ctx.beginPath();
    ctx.arc(cx, cy, r, start, start + sweep);
    ctx.strokeStyle = "rgba(13,13,15,0.09)";
    ctx.stroke();

    ctx.beginPath();
    ctx.arc(cx, cy, r, start, start + sweep * (value / 100));
    ctx.strokeStyle = scoreColor(value);
    ctx.stroke();

    // tick marks
    for (let i = 0; i <= 10; i += 1) {
      const a = start + sweep * (i / 10);
      const inner = r - size * 0.075;
      const outer = r - size * 0.105;
      ctx.beginPath();
      ctx.moveTo(cx + Math.cos(a) * inner, cy + Math.sin(a) * inner);
      ctx.lineTo(cx + Math.cos(a) * outer, cy + Math.sin(a) * outer);
      ctx.strokeStyle = i / 10 <= value / 100 ? "#0d0d0f" : "rgba(13,13,15,0.18)";
      ctx.lineWidth = 1.5;
      ctx.stroke();
    }
  }

  function drawRadar(canvas, radar) {
    const { ctx, size } = prep(canvas);
    const cx = size / 2;
    const cy = size / 2;
    const r = size * 0.30;
    const labels = Object.keys(radar);
    if (!labels.length) return;
    const n = labels.length;
    const angle = (i) => -Math.PI / 2 + (i * 2 * Math.PI) / n;

    for (let ring = 1; ring <= 4; ring += 1) {
      ctx.beginPath();
      for (let i = 0; i <= n; i += 1) {
        const a = angle(i % n);
        const rr = (r * ring) / 4;
        const x = cx + Math.cos(a) * rr;
        const y = cy + Math.sin(a) * rr;
        i === 0 ? ctx.moveTo(x, y) : ctx.lineTo(x, y);
      }
      ctx.strokeStyle = "rgba(13,13,15,0.10)";
      ctx.lineWidth = 1;
      ctx.stroke();
    }

    for (let i = 0; i < n; i += 1) {
      const a = angle(i);
      ctx.beginPath();
      ctx.moveTo(cx, cy);
      ctx.lineTo(cx + Math.cos(a) * r, cy + Math.sin(a) * r);
      ctx.strokeStyle = "rgba(13,13,15,0.08)";
      ctx.stroke();
    }

    ctx.beginPath();
    labels.forEach((key, i) => {
      const a = angle(i);
      const v = Math.max(4, Math.min(100, Number(radar[key]) || 0)) / 100;
      const x = cx + Math.cos(a) * r * v;
      const y = cy + Math.sin(a) * r * v;
      i === 0 ? ctx.moveTo(x, y) : ctx.lineTo(x, y);
    });
    ctx.closePath();
    ctx.fillStyle = "rgba(201,247,61,0.55)";
    ctx.fill();
    ctx.strokeStyle = "#0d0d0f";
    ctx.lineWidth = 1.8;
    ctx.stroke();

    ctx.font = "600 8px 'JetBrains Mono', monospace";
    ctx.fillStyle = "rgba(13,13,15,0.55)";
    labels.forEach((key, i) => {
      const a = angle(i);
      const label = shortAxis(key);
      const gap = r + 14 + (label.length > 4 ? 6 : 0);
      const x = cx + Math.cos(a) * gap;
      const y = cy + Math.sin(a) * gap;
      ctx.textAlign = Math.abs(Math.cos(a)) < 0.3 ? "center" : Math.cos(a) > 0 ? "left" : "right";
      ctx.textBaseline = "middle";
      ctx.fillText(label, x, y);
    });
  }

  const sevTag = (sev) => el("span", { class: "tag " + (sev || "info"), text: (sev || "info").toUpperCase() });

  function bulletList(items, emptyText) {
    if (!items || !items.length) return el("p", { class: "tiny", text: emptyText || "None recorded." });
    return el("ul", { class: "small", style: { paddingLeft: "16px", lineHeight: "1.65" } },
      ...items.map((item) => el("li", { text: String(item) })));
  }

  function render(payload) {
    const tpl = document.getElementById("tpl-report");
    const root = $("#report");
    root.replaceChildren(tpl.content.cloneNode(true));

    const council = payload.council || {};
    const verdict = council.verdict || {};
    const scores = payload.scores || {};
    const consensus = council.consensus || {};
    const evidence = payload.evidence || {};
    const riskScore = verdict.risk_score != null ? verdict.risk_score : scores.risk_score || 0;

    document.title = payload.host + " — MANTIS report";
    $("#r-crumb").textContent = "Report · " + date(payload.created_at);
    $("#r-host").textContent = payload.host;
    const scoreNode = $("#r-score");
    scoreNode.textContent = "0";
    countUp(scoreNode, Math.round(riskScore), { duration: 900 });
    $("#r-risk").textContent = "Overall risk · " + String(verdict.overall_risk || "unknown").toUpperCase();
    $("#r-headline").textContent = verdict.headline || "No headline produced";
    $("#r-summary").textContent = verdict.executive_summary || "No executive summary was produced for this run.";

    const meta = [
      el("span", { class: "tag ok", text: "GRADE " + (scores.grade || "?") }),
      el("span", { class: "tag", text: "POSTURE " + (scores.posture_score != null ? scores.posture_score : "—") }),
      verdict.confidence != null ? el("span", { class: "tag", text: "CONFIDENCE " + Math.round(verdict.confidence * 100) + "%" }) : null,
      consensus.agreement != null
        ? el("span", { class: "tag", text: "AGREEMENT " + Math.round(consensus.agreement * 100) + "%" })
        : null,
      verdict.scanner_only ? el("span", { class: "tag medium", text: "SCANNER ONLY" }) : null,
      verdict.degraded && !verdict.scanner_only ? el("span", { class: "tag medium", text: "DEGRADED · SYNTHESIS FAILED" }) : null,
      (council.roster || []).length ? el("span", { class: "tag", text: (council.roster || []).length + " MODELS" }) : null,
    ].filter(Boolean);
    $("#r-meta").replaceChildren(...meta);

    drawGauge($("#r-gauge"), riskScore);
    drawRadar($("#r-radar"), scores.radar || {});

    // ---- corroborated findings
    const corroborated = (consensus.corroborated_findings || []).slice(0, 10);
    $("#r-support-note").textContent = corroborated.length
      ? "Support = models independently reporting the item"
      : "";
    const corrHost = $("#r-corroborated");
    if (!corroborated.length) {
      corrHost.replaceChildren(el("div", { class: "empty", text: "No cross-model findings (scanner-only run)." }));
    } else {
      corrHost.classList.add("enter-stagger");
      corrHost.replaceChildren(...corroborated.map((item) =>
        el("div", { class: "finding" },
          sevTag(item.severity),
          el("div", {},
            el("div", { class: "finding-title", text: item.title || "Untitled" }),
            item.remediation ? el("div", { class: "finding-fix", text: "→ " + item.remediation }) : null,
            item.models && item.models.length
              ? el("div", { class: "finding-ev", text: item.models.join(" · ") })
              : null),
          el("span", { class: "tag ok", text: item.support || "" }))));
    }

    // ---- ranked plan
    const plan = verdict.priorities || [];
    const planHost = $("#r-plan");
    if (!plan.length) {
      planHost.replaceChildren(el("div", { class: "empty", text: "No remediation plan was produced." }));
    } else {
      planHost.replaceChildren(
        el("table", { class: "table" },
          el("thead", {}, el("tr", {},
            el("th", { text: "Action" }), el("th", { text: "Sev" }),
            el("th", { text: "Owner" }), el("th", { text: "Effort" }))),
          el("tbody", {}, ...plan.slice(0, 8).map((item, i) =>
            el("tr", {},
              el("td", {},
                el("div", { class: "plan-row" },
                  el("span", { class: "plan-rank", text: String(item.rank || i + 1).padStart(2, "0") }),
                  el("div", {},
                    el("div", { class: "plan-action", text: item.action || "" }),
                    item.framework ? el("div", { class: "tiny", text: item.framework }) : null))),
              el("td", {}, sevTag(item.severity)),
              el("td", { class: "tiny", text: item.owner || "—" }),
              el("td", { class: "mono tiny", text: item.effort || "—" }))))));
      const owners = new Set(plan.map((p) => p.owner || "unassigned")).size;
      const effort = ["S", "M", "L"]
        .map((k) => k + " " + plan.filter((p) => String(p.effort || "").toUpperCase().startsWith(k)).length)
        .join("  ");
      planHost.append(
        el("div", { class: "plan-sum" },
          el("span", { text: plan.length + (plan.length === 1 ? " action" : " actions") }),
          el("span", { text: owners + (owners === 1 ? " owner" : " owners") }),
          el("span", { text: "effort  " + effort })));
    }

    // ---- council reviews
    const reviews = council.reviews || [];
    $("#r-council-note").textContent = reviews.length
      ? reviews.length + " of " + (council.roster || []).length + " models produced a review"
      : "";
    const reviewHost = $("#r-reviews");
    if (!reviews.length) {
      reviewHost.replaceChildren(el("div", { class: "empty", text: "No council reviews for this run." }));
    } else {
      reviewHost.replaceChildren(...reviews.map((review) =>
        el("div", { class: "council-card" },
          el("h4", {},
            el("span", { class: "model-badge", text: PROVIDER_BADGE[review.provider] || "AI" }),
            el("span", { text: review.label || review.model }),
            el("div", { class: "spacer" }),
            sevTag(review.risk_rating)),
          el("div", { class: "tiny", style: { marginTop: "4px" },
            text: (review.family || "") + " · " + (review.lens_passes || 0) + "/5 lenses · " +
              Math.round((review.latency_ms || 0) / 100) / 10 + "s" }),
          el("p", { text: review.summary || "" }),
          review.findings && review.findings.length
            ? el("ul", {}, ...review.findings.slice(0, 5).map((f) =>
                el("li", {}, el("b", { text: f.title }), " — " + (f.severity || ""))))
            : null,
          review.top_actions && review.top_actions.length
            ? el("div", { style: { marginTop: "10px" } },
                el("div", { class: "eyebrow", style: { marginBottom: "4px" }, text: "Top actions" }),
                bulletList(review.top_actions.slice(0, 4)))
            : null)));
    }

    const rejected = council.rejected || [];
    $("#r-rejected").replaceChildren(
      rejected.length
        ? el("details", { class: "raw" },
            el("summary", { text: "Models not seated (" + rejected.length + ")" }),
            el("pre", { text: rejected.map((r) => r.label + " — " + r.reason).join("\n") }))
        : el("span")
    );

    // ---- peer review
    const peer = council.peer || [];
    $("#r-peer").replaceChildren(
      peer.length
        ? el("div", { style: { display: "flex", flexDirection: "column", gap: "14px" } },
            ...peer.map((item) =>
              el("div", {},
                el("div", { style: { display: "flex", alignItems: "center", gap: "8px", marginBottom: "8px" } },
                  el("b", { style: { fontSize: "13px" }, text: item.reviewer || "Reviewer" }),
                  item.best_review ? el("span", { class: "tag", text: "BEST: " + item.best_review }) : null),
                item.scores && Object.keys(item.scores).length
                  ? el("div", { style: { display: "flex", gap: "6px", flexWrap: "wrap", marginBottom: "8px" } },
                      ...Object.entries(item.scores).map(([k, v]) =>
                        el("span", { class: "tag", text: shortModel(k) + " " + v + "/10" })))
                  : null,
                bulletList(item.feedback, "No feedback recorded."),
                item.disagreements && item.disagreements.length
                  ? el("div", { style: { marginTop: "10px" } },
                      el("div", { class: "eyebrow", style: { marginBottom: "4px" }, text: "Disagreements" }),
                      bulletList(item.disagreements))
                  : null,
                item.missed_risks && item.missed_risks.length
                  ? el("div", { style: { marginTop: "10px" } },
                      el("div", { class: "eyebrow", style: { marginBottom: "4px" }, text: "Missed risks" }),
                      bulletList(item.missed_risks))
                  : null)))
        : el("div", { class: "empty", text: "Peer review did not run." })
    );

    // ---- safeguard
    const sg = council.safeguard || {};
    const verdictText = String(sg.verdict || "").toLowerCase();
    const passed = ["pass", "passed", "ok", "clean"].includes(verdictText);
    $("#r-sg-badge").replaceChildren(
      sg.verdict
        ? el("span", { class: "tag " + (passed ? "ok" : "bad"), text: passed ? "QC PASS" : "QC FAIL" })
        : el("span")
    );
    $("#r-safeguard").replaceChildren(
      sg.verdict
        ? el("div", {},
            el("div", { class: "tiny", style: { marginBottom: "10px" },
              text: "by " + (sg.model || "safeguard") + " · confidence " +
                Math.round((sg.confidence || 0) * 100) + "% · injection risk " +
                String(sg.prompt_injection_risk || "?").toUpperCase() }),
            sg.critical_gaps && sg.critical_gaps.length
              ? el("div", {},
                  el("div", { class: "eyebrow", style: { marginBottom: "4px" }, text: "Critical gaps" }),
                  bulletList(sg.critical_gaps))
              : null,
            sg.unsupported_claims && sg.unsupported_claims.length
              ? el("div", { style: { marginTop: "12px" } },
                  el("div", { class: "eyebrow", style: { marginBottom: "4px" }, text: "Unsupported claims" }),
                  bulletList(sg.unsupported_claims))
              : null,
            sg.guardrails && sg.guardrails.length
              ? el("div", { style: { marginTop: "12px" } },
                  el("div", { class: "eyebrow", style: { marginBottom: "4px" }, text: "Runtime guardrails" }),
                  bulletList(sg.guardrails))
              : null)
        : el("div", { class: "empty", text: "Safeguard pass did not run." })
    );

    // ---- compliance
    const compliance = verdict.compliance || [];
    $("#r-compliance").replaceChildren(
      compliance.length
        ? el("table", { class: "table" },
            el("thead", {}, el("tr", {},
              el("th", { text: "Framework" }), el("th", { text: "Status" }), el("th", { text: "Note" }))),
            el("tbody", {}, ...compliance.map((row) =>
              el("tr", {},
                el("td", { style: { fontWeight: "600", fontSize: "12.5px" }, text: row.framework }),
                el("td", {}, el("span", {
                  class: "tag " + (row.status === "gap" ? "critical" : row.status === "partial" ? "medium" : "ok"),
                  text: String(row.status || "").toUpperCase(),
                })),
                el("td", { class: "tiny", text: row.note || "" })))))
        : el("div", { class: "empty", text: "No framework mapping for this run." })
    );

    // ---- automated findings
    const findings = (evidence.findings || []).slice().sort(
      (a, b) => (SEV_ORDER[a.severity] ?? 9) - (SEV_ORDER[b.severity] ?? 9)
    );
    $("#r-auto-note").textContent = findings.length + " items, evidence-backed";
    $("#r-findings").replaceChildren(
      findings.length
        ? el("div", {}, ...findings.map((f) =>
            el("div", { class: "finding" },
              sevTag(f.severity),
              el("div", {},
                el("div", { class: "finding-title", text: f.title }),
                f.evidence ? el("div", { class: "finding-ev", text: f.evidence }) : null,
                f.remediation ? el("div", { class: "finding-fix", text: "→ " + f.remediation }) : null),
              el("span", { class: "tag", text: f.category || "" }))))
        : el("div", { class: "empty", text: "No deterministic findings." })
    );

    // ---- raw evidence
    $("#r-raw-body").textContent = JSON.stringify(evidence, null, 2);

    // ---- actions
    $("#r-export").addEventListener("click", () => {
      const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const link = el("a", { href: url, download: payload.host + "-mantis-report.json" });
      document.body.append(link);
      link.click();
      link.remove();
      // Revoke after the click so the browser can start the download but the blob is freed.
      window.setTimeout(() => URL.revokeObjectURL(url), 4000);
    });
    $("#r-rerun").href = "/app/scan?target=" + encodeURIComponent(payload.host);

    window.addEventListener("resize", () => {
      drawGauge($("#r-gauge"), riskScore);
      drawRadar($("#r-radar"), scores.radar || {});
    });
  }

  async function boot() {
    await window.M.mountShell({ active: "/app/history", title: "Report", sub: "Decision-grade assessment" });
    const id = new URLSearchParams(location.search).get("id");
    if (!id) {
      $("#report").replaceChildren(el("div", { class: "empty", text: "No report id supplied." }));
      return;
    }
    try {
      const payload = await api("/api/scans/" + encodeURIComponent(id));
      render(payload);
    } catch (err) {
      $("#report").replaceChildren(
        el("div", { class: "panel" },
          el("div", { class: "panel-body" },
            el("div", { class: "empty" },
              el("div", { style: { marginBottom: "10px" }, text: err.message }),
              el("a", { class: "btn btn-ghost btn-sm", href: "/app/history", text: "Back to reports" }))))
      );
    }
  }

  boot();
})();
