/* Sentinel: continuous monitoring, drift and live alerts. */
(function () {
  "use strict";
  const { el, api, date, $, toast } = window.M;

  const sevClass = (s) => ({ critical: "critical", high: "high", medium: "medium", low: "low" }[s] || "info");
  const gradeClass = (g) => ({ A: "ok", B: "ok", C: "medium", D: "high", F: "critical" }[g] || "info");

  let lastAlertAt = 0;
  let knownAlertIds = new Set();
  let firstLoad = true;

  /* ---------------------------------------------------------------- stats */
  function renderStats(summary) {
    const box = $("#sentinel-stats");
    const cards = [
      ["Monitors", summary.monitors, ""],
      ["Active", summary.active, "ok"],
      ["Open alerts", summary.open_alerts, summary.open_alerts ? "medium" : "ok"],
      ["Critical", summary.critical_alerts, summary.critical_alerts ? "critical" : "ok"],
    ];
    box.replaceChildren(...cards.map(([label, value, tone]) =>
      el("div", { class: "panel", style: { padding: "14px" } },
        el("div", { class: "eyebrow", text: label }),
        el("div", { class: "mono " + tone, style: { fontSize: "26px", marginTop: "4px" }, text: String(value ?? 0) }))));
  }

  /* ------------------------------------------------------------- monitors */
  function driftLine(monitor) {
    const d = monitor.last_drift || {};
    if (!d.at) return el("span", { class: "small faint", text: "Awaiting first check" });
    const bits = [];
    const newSerious = (d.new || []).filter((f) => f.severity === "critical" || f.severity === "high");
    if (newSerious.length) bits.push(el("span", { class: "tag high", text: newSerious.length + " new serious" }));
    if ((d.resolved || []).length) bits.push(el("span", { class: "tag ok", text: (d.resolved || []).length + " resolved" }));
    if (d.risk_delta) {
      const up = d.risk_delta > 0;
      bits.push(el("span", { class: "tag " + (up ? "high" : "ok"), text: "risk " + (up ? "+" : "") + d.risk_delta }));
    }
    if (!bits.length) bits.push(el("span", { class: "small faint", text: "No change since last check" }));
    return el("div", { style: { display: "flex", gap: "6px", flexWrap: "wrap", marginTop: "6px" } }, ...bits);
  }

  function monitorRow(monitor) {
    const next = monitor.enabled ? date(monitor.next_run_at) : "paused";
    return el("div", {
      class: "row", style: {
        display: "grid", gridTemplateColumns: "minmax(160px,1.4fr) 90px 90px minmax(150px,1.6fr) auto",
        gap: "12px", alignItems: "center", padding: "13px 14px", borderTop: "1px solid var(--line)",
      },
    },
      el("div", {},
        el("div", {}, el("b", { text: monitor.host })),
        el("div", { class: "small faint", text: monitor.company || "—" }),
        monitor.webhook_url ? el("div", { class: "small", style: { color: "var(--lime)" }, text: "webhook on" }) : null),
      el("div", {},
        el("span", { class: "tag " + gradeClass(monitor.last_grade), text: monitor.last_grade || "—" }),
        el("div", { class: "mono small faint", text: "risk " + Math.round(monitor.last_risk || 0) })),
      el("div", { class: "small faint" },
        el("div", { text: monitor.enabled ? "next" : "paused" }),
        el("div", { class: "mono", style: { fontSize: "11px" }, text: next })),
      driftLine(monitor),
      el("div", { style: { display: "flex", gap: "6px", flexWrap: "wrap", justifyContent: "flex-end" } },
        el("button", {
          class: "btn btn-ghost btn-sm", text: "Check now",
          onclick: async (e) => {
            e.currentTarget.disabled = true;
            e.currentTarget.textContent = "Checking…";
            try {
              const res = await api(`/api/monitors/${monitor.id}/run`, { method: "POST" });
              toast(`Checked ${monitor.host}: grade ${res.grade}, ${res.alerts.length} new alert(s)`, "ok");
              await refresh();
            } catch (err) {
              toast(err.message, "bad");
              e.currentTarget.disabled = false;
              e.currentTarget.textContent = "Check now";
            }
          },
        }),
        el("button", {
          class: "btn btn-ghost btn-sm", text: monitor.enabled ? "Pause" : "Resume",
          onclick: async () => {
            try {
              await api(`/api/monitors/${monitor.id}/toggle`, { method: "POST" });
              await refresh();
            } catch (err) { toast(err.message, "bad"); }
          },
        }),
        el("button", {
          class: "btn btn-ghost btn-sm", text: "Remove",
          onclick: async () => {
            if (!confirm(`Stop monitoring ${monitor.host}?`)) return;
            try {
              await api(`/api/monitors/${monitor.id}`, { method: "DELETE" });
              await refresh();
            } catch (err) { toast(err.message, "bad"); }
          },
        })));
  }

  function renderMonitors(monitors) {
    const box = $("#monitors");
    if (!monitors.length) {
      box.replaceChildren(el("div", { class: "empty" },
        el("div", { style: { marginBottom: "10px" }, text: "No companies under watch yet." }),
        el("div", { class: "small faint", text: "Add a target above and Sentinel will baseline it, then re-check on your schedule and alert you when something serious changes." })));
      return;
    }
    box.replaceChildren(...monitors.map(monitorRow));
  }

  /* --------------------------------------------------------------- alerts */
  function alertRow(alert) {
    return el("div", {
      style: { padding: "13px 14px", borderTop: "1px solid var(--line)", opacity: alert.acknowledged ? 0.55 : 1 },
    },
      el("div", { style: { display: "flex", gap: "10px", alignItems: "center", flexWrap: "wrap" } },
        el("span", { class: "tag " + sevClass(alert.severity), text: alert.severity.toUpperCase() }),
        el("b", { text: alert.title }),
        el("span", { class: "spacer", style: { flex: "1" } }),
        el("span", { class: "mono small faint", text: date(alert.created_at) }),
        alert.acknowledged
          ? el("span", { class: "tag ok", text: "acknowledged" })
          : el("button", {
              class: "btn btn-ghost btn-sm", text: "Acknowledge",
              onclick: async () => {
                try {
                  await api(`/api/alerts/${alert.id}/ack`, { method: "POST" });
                  await refresh();
                } catch (err) { toast(err.message, "bad"); }
              },
            })),
      el("div", { class: "small faint", style: { marginTop: "4px" }, text: alert.host }),
      alert.detail ? el("pre", {
        class: "small", style: {
          whiteSpace: "pre-wrap", margin: "8px 0 0", fontFamily: "inherit",
          color: "var(--fg-dim)", maxHeight: "170px", overflow: "auto",
        }, text: alert.detail,
      }) : null,
      el("div", { class: "small faint", style: { marginTop: "6px" },
        text: "delivery: " + (alert.delivered || "in_app") + (alert.delivery_error ? " — " + alert.delivery_error : "") }));
  }

  function renderAlerts(alerts) {
    const box = $("#alerts");
    if (!alerts.length) {
      box.replaceChildren(el("div", { class: "empty", text: "No alerts yet. Sentinel only speaks when something serious changes." }));
      return;
    }
    box.replaceChildren(...alerts.map(alertRow));
  }

  /* ----------------------------------------------------------- data loop */
  async function refresh(quiet) {
    try {
      const onlyOpen = $("#only-open").checked;
      const [summary, monitors, alerts] = await Promise.all([
        api("/api/sentinel/summary"),
        api("/api/monitors"),
        api(`/api/alerts?limit=60${onlyOpen ? "&only_open=true" : ""}`),
      ]);
      renderStats(summary);
      renderMonitors(monitors.monitors || []);
      renderAlerts(alerts.alerts || []);

      const ids = new Set((alerts.alerts || []).map((a) => a.id));
      if (!firstLoad) {
        const fresh = (alerts.alerts || []).filter(
          (a) => !knownAlertIds.has(a.id) && a.severity !== "info");
        if (fresh.length) {
          const worst = fresh.some((a) => a.severity === "critical") ? "critical" : "high";
          toast(`${fresh.length} new alert(s) — ${fresh[0].title}`, "bad");
        }
      }
      knownAlertIds = ids;
      firstLoad = false;
      if (alerts.server_time) lastAlertAt = alerts.server_time;
      $("#live-pill").textContent = "● live";
    } catch (err) {
      if (!quiet) toast(err.message, "bad");
      $("#live-pill").textContent = "● offline";
    }
  }

  /* ------------------------------------------------------------- create */
  $("#add-toggle").addEventListener("click", () => {
    const panel = $("#add-panel");
    panel.hidden = !panel.hidden;
    if (!panel.hidden) $("#m-target").focus();
  });

  $("#monitor-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const status = $("#m-status");
    const submit = $("#m-submit");
    if (!$("#m-auth").checked) {
      status.textContent = "Tick the authorisation box to continue.";
      return;
    }
    submit.disabled = true;
    status.textContent = "Baselining the target — running live checks…";
    try {
      const res = await api("/api/monitors", {
        method: "POST",
        body: {
          target: $("#m-target").value.trim(),
          company: $("#m-company").value.trim(),
          cadence_minutes: parseInt($("#m-cadence").value, 10),
          webhook_url: $("#m-webhook").value.trim(),
          alert_email: $("#m-email").value.trim(),
          authorized: true,
        },
      });
      const grade = (res.baseline && res.baseline.grade) || "—";
      toast(`Monitoring ${res.monitor.host}. Baseline grade ${grade}.`, "ok");
      $("#monitor-form").reset();
      $("#add-panel").hidden = true;
      await refresh();
    } catch (err) {
      status.textContent = err.message;
    } finally {
      submit.disabled = false;
      status.textContent = "";
    }
  });

  $("#only-open").addEventListener("change", () => refresh(true));

  refresh(true);
  // Poll for new alerts so the feed stays live without a long-held connection.
  setInterval(() => refresh(true), 15000);
})();
