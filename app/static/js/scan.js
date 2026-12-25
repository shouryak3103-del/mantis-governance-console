/* Live assessment run: SSE over POST, roster pips, signal feed. */
(function () {
  "use strict";
  const { el, api, $, time } = window.M;

  const LENS_KEYS = ["governance", "privacy", "appsec", "infrastructure", "supplychain"];
  const LENS_SHORT = { governance: "GOV", privacy: "PRIV", appsec: "APP", infrastructure: "INF", supplychain: "SUP" };
  const PROVIDER_TAG = { openrouter: "OR", groq: "GQ", gemini: "GM" };
  const SEV_CODE = { critical: "CRIT", high: "HIGH", medium: "MED", low: "LOW", info: "INFO" };

  const form = $("#scan-form");
  const feed = $("#feed");
  const roster = $("#roster");
  const progress = $("#progress");
  const stateTag = $("#run-state");
  const elapsed = $("#elapsed");
  const errorBox = $("#form-error");

  let cards = {};
  let started = 0;
  let timer = null;
  let passesDone = 0;
  let passesTotal = 0;

  function line(parts) {
    const row = el("div", { class: "ln" }, el("span", { class: "t", text: time(Date.now() / 1000) }));
    for (const [cls, text] of parts) row.append(el("span", { class: cls, text }));
    feed.append(row);
    feed.scrollTop = feed.scrollHeight;
    while (feed.childElementCount > 400) feed.firstElementChild.remove();
  }

  function setProgress(done, total) {
    const pct = total ? Math.min(100, Math.round((done / total) * 100)) : 0;
    progress.style.width = pct + "%";
  }

  function buildRoster(models) {
    cards = {};
    passesTotal = models.length * 5 + models.length + 3;
    roster.replaceChildren(
      ...models.map((model) => {
        const pips = {};
        const pipRow = el("div", { class: "pips" });
        for (const key of LENS_KEYS) {
          const pip = el("div", { class: "pip", text: LENS_SHORT[key], title: key });
          pips[key] = pip;
          pipRow.append(pip);
        }
        const card = el("div", { class: "model-card" },
          el("div", { class: "model-top" },
            el("div", { class: "model-badge", text: PROVIDER_TAG[model.provider] || "AI" }),
            el("div", { style: { minWidth: 0 } },
              el("div", { class: "model-name", text: model.label, title: model.id }),
              el("div", { class: "model-prov", text: (model.family || model.provider) + " · " + model.tier }))),
          pipRow);
        cards[model.id] = { node: card, pips };
        return card;
      })
    );
  }

  function markPip(modelId, lens, status, rating) {
    const card = cards[modelId];
    if (!card || !card.pips[lens]) return;
    const pip = card.pips[lens];
    pip.className = "pip";
    if (status === "start") {
      pip.classList.add("running");
      pip.textContent = "···";
    } else if (status === "error") {
      pip.classList.add("error");
      pip.textContent = "ERR";
    } else {
      pip.classList.add("done");
      pip.textContent = SEV_CODE[String(rating || "").toLowerCase()] || "OK";
      pip.title = (rating || "") + " · " + lens;
    }
  }

  function handle(event) {
    switch (event.type) {
      case "phase":
        if (event.status === "running") {
          stateTag.textContent = event.phase;
          stateTag.className = "tag medium";
          line([["", event.detail || (event.phase + "…")]]);
        } else if (event.status === "error") {
          line([["bad", event.phase + " failed — " + (event.detail || "")]]);
        } else {
          line([["ok", event.phase + " complete"], ["faint", event.detail || ""]]);
        }
        break;

      case "council":
        buildRoster(event.models || []);
        line([["ok", (event.models || []).length + " models seated"]]);
        for (const rejected of event.rejected || []) {
          line([["bad", rejected.label + ": " + rejected.reason]]);
        }
        break;

      case "pass":
        if (event.status === "start") {
          markPip(event.model, event.lens, "start");
        } else if (event.status === "done") {
          markPip(event.model, event.lens, "done", event.risk_rating);
          passesDone += 1;
          setProgress(passesDone, passesTotal);
          line([
            ["who", event.model_label],
            ["faint", event.lens_name],
            ["", (event.risk_rating || "").toUpperCase()],
            ["faint", event.findings + " finding(s) · " + Math.round((event.latency_ms || 0) / 100) / 10 + "s"],
          ]);
        } else {
          markPip(event.model, event.lens, "error");
          passesDone += 1;
          setProgress(passesDone, passesTotal);
          line([["who", event.model_label], ["bad", event.lens_name + " failed"], ["faint", event.error || ""]]);
        }
        break;

      case "review":
        passesDone += 1;
        setProgress(passesDone, passesTotal);
        line([["who", event.model_label], ["ok", "consolidated review → " + (event.risk_rating || "").toUpperCase()]]);
        break;

      case "peer":
        line([["who", event.reviewer], event.error ? ["bad", "peer audit failed"] : ["ok", "peer audit recorded"]]);
        break;

      case "safeguard":
        if (event.error) {
          line([["bad", "safeguard failed: " + event.error]]);
        } else {
          line([["ok", "safeguard → QC " + String(event.verdict || "").toUpperCase()],
            ["faint", "injection risk " + (event.prompt_injection_risk || "?")]]);
        }
        break;

      case "consensus":
        line([
          ["ok", "consensus computed"],
          ["faint", event.agreement != null
            ? Math.round(event.agreement * 100) + "% agreement across " + (event.models || []).length + " models"
            : "single-model panel: no agreement score"],
        ]);
        break;

      case "verdict":
        line([["ok", "verdict ready"], ["faint", event.verdict && event.verdict.headline ? event.verdict.headline : ""]]);
        break;

      case "scan":
        line([["ok", "evidence collected"], ["faint", (event.evidence.findings || []).length + " deterministic findings"]]);
        break;

      case "saved":
        stateTag.textContent = "complete";
        stateTag.className = "tag ok";
        setProgress(1, 1);
        window.M.toast("Report ready — opening it", "ok");
        window.setTimeout(() => { location.href = "/app/verdict?id=" + event.scan_id; }, 900);
        break;

      case "error":
        line([["bad", event.message]]);
        stateTag.textContent = "failed";
        stateTag.className = "tag bad";
        window.M.toast(event.message || "The assessment failed.", "bad");
        break;

      case "done":
        if (timer) window.clearInterval(timer);
        form.querySelector("#submit").disabled = false;
        break;
    }
  }

  async function run(payload) {
    const response = await fetch("/api/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      credentials: "same-origin",
      body: JSON.stringify(payload),
    });
    if (!response.ok) {
      const data = await response.json().catch(() => ({}));
      throw new Error(data.detail || "Request failed (" + response.status + ")");
    }
    const reader = response.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      let cut;
      while ((cut = buffer.indexOf("\n\n")) >= 0) {
        const chunk = buffer.slice(0, cut);
        buffer = buffer.slice(cut + 2);
        for (const raw of chunk.split("\n")) {
          if (!raw.startsWith("data: ")) continue;
          try {
            handle(JSON.parse(raw.slice(6)));
          } catch (_) {
            /* ignore malformed frame */
          }
        }
      }
    }
  }

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    errorBox.classList.remove("show");
    const target = $("#target").value.trim();
    const payload = {
      target,
      company: $("#company").value.trim(),
      depth: $("#depth").value,
      authorized: $("#authorized").checked,
    };
    if (!target) {
      errorBox.textContent = "Enter a domain to assess.";
      errorBox.classList.add("show");
      return;
    }
    if (!payload.authorized) {
      errorBox.textContent = "Confirm you are authorised to assess this domain.";
      errorBox.classList.add("show");
      return;
    }

    $("#submit").disabled = true;
    stateTag.textContent = "running";
    stateTag.className = "tag live";
    feed.replaceChildren();
    roster.replaceChildren(el("div", { class: "empty", style: { gridColumn: "1/-1" }, text: "Seating the panel…" }));
    cards = {};
    passesDone = 0;
    passesTotal = 1;
    setProgress(0, 1);
    started = Date.now();
    if (timer) window.clearInterval(timer);
    timer = window.setInterval(() => {
      elapsed.textContent = Math.floor((Date.now() - started) / 1000) + "s";
    }, 1000);

    try {
      await run(payload);
    } catch (err) {
      errorBox.textContent = err.message;
      errorBox.classList.add("show");
      line([["bad", err.message]]);
      stateTag.textContent = "failed";
      stateTag.className = "tag bad";
      $("#submit").disabled = false;
    }
  });

  // Prefill from a query string so links like /app/scan?target=acme.com work.
  const params = new URLSearchParams(location.search);
  if (params.get("target")) $("#target").value = params.get("target");

  window.M.mountShell({ active: "/app/scan", title: "New assessment", sub: "Live council run" });
})();
