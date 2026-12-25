/* Animated walkthrough: six steps, auto-advance with pause, keyboard control. */
(function () {
  "use strict";
  const { $, el } = window.M;

  /* ------------------------------------------------------------------ visuals */
  function frame(content) {
    return `<svg viewBox="0 0 400 260" role="img">
      <rect class="v-frame" x="12" y="12" width="376" height="236" rx="3"/>
      ${content}
    </svg>`;
  }

  function grid() {
    let out = "";
    for (let x = 12; x <= 388; x += 47) out += `<line class="v-rule" x1="${x}" y1="12" x2="${x}" y2="248"/>`;
    for (let y = 12; y <= 248; y += 47) out += `<line class="v-rule" x1="12" y1="${y}" x2="388" y2="${y}"/>`;
    return out;
  }

  const visuals = [
    // 1 — authorise
    () => frame(`
      ${grid()}
      <rect x="46" y="74" width="196" height="52" rx="2" fill="#fff" stroke="#0d0d0f" stroke-width="1.4"/>
      <text class="v-label" x="60" y="92">Target domain</text>
      <text class="v-strong" x="60" y="112">acme.com</text>
      <rect x="262" y="74" width="92" height="52" rx="2" fill="#C9F73D" stroke="#0d0d0f" stroke-width="1.4"/>
      <path class="draw v-ink" d="M286 100l8 9 16-19" stroke="#0d0d0f" stroke-width="3" style="animation-delay:.3s"/>
      <text class="v-label" x="46" y="146">Protected — refused in code</text>
      <rect x="46" y="156" width="150" height="26" rx="2" fill="#fff" stroke="#D92D20" stroke-width="1.2" stroke-dasharray="3 3"/>
      <text class="v-mono" x="58" y="173" style="fill:#D92D20">treasury.gov</text>
      <line class="v-ink" x1="52" y1="182" x2="192" y2="157" style="stroke:#D92D20" stroke-width="1.6"/>
      <text class="v-label" x="46" y="205">.gov · .mil · .int rejected before any probe</text>
      <g class="pop" style="animation-delay:.7s">
        <circle cx="308" cy="176" r="17" fill="#fff" stroke="#0D0D0F" stroke-width="1.4"/>
        <path class="v-ink" d="M300 176l6 6 11-13" stroke-width="2"/>
      </g>`),

    // 2 — collect
    () => {
      const rows = [
        ["DNS", 84], ["TLS", 62], ["HEADERS", 96], ["EMAIL AUTH", 70],
        ["PATHS", 54], ["SECRETS", 44], ["CVEs", 76],
      ];
      const bars = rows
        .map(([label, width], i) => `
        <g class="slide-in" style="animation-delay:${(i * 0.11).toFixed(2)}s">
          <text class="v-label" x="46" y="${56 + i * 26}">${label}</text>
          <rect x="132" y="${47 + i * 26}" width="${width}" height="8" fill="#0D0D0F"/>
          <rect x="132" y="${47 + i * 26}" width="4" height="8" fill="#C9F73D"/>
        </g>`)
        .join("");
      return frame(`${grid()}${bars}
        <text class="v-label" x="46" y="238">Deterministic · read-only · timestamped</text>`);
    },

    // 3 — seat the panel
    () => {
      const models = [
        ["GLM 5.3", "OR", 0],
        ["Kimi K2", "GQ", 0.1],
        ["Gemini 2.5 Flash", "GM", 0.2],
        ["Gemma 4 31B", "OR", 0.3],
        ["Llama 3.3 70B", "GQ", 0.4],
      ];
      const chips = models
        .map(([name, tag, delay], i) => `
        <g class="pop" style="animation-delay:${delay}s">
          <rect x="40" y="${40 + i * 34}" width="228" height="26" rx="2" fill="#fff" stroke="rgba(13,13,15,.28)"/>
          <rect x="40" y="${40 + i * 34}" width="26" height="26" rx="2" fill="#C9F73D" stroke="#0D0D0F" stroke-width="1"/>
          <text class="v-mono" x="53" y="${58 + i * 34}" text-anchor="middle" style="fill:#0D0D0F;font-weight:700">${tag}</text>
          <text class="v-strong" x="78" y="${58 + i * 34}">${name}</text>
        </g>`)
        .join("");
      return frame(`${grid()}${chips}
        <g class="pop" style="animation-delay:.6s">
          <rect x="288" y="74" width="66" height="26" rx="2" fill="#fff" stroke="#D92D20" stroke-dasharray="3 3"/>
          <text class="v-mono" x="296" y="91" style="fill:#D92D20">429</text>
          <text class="v-label" x="288" y="116">quota</text>
        </g>
        <text class="v-label" x="40" y="238">Rejections are reported, never hidden</text>`);
    },

    // 4 — five lenses
    () => {
      const nodes = ["GOV", "PRIV", "APP", "INF", "SUP"];
      const cx = 200;
      const cy = 128;
      const r = 78;
      const points = nodes.map((label, i) => {
        const angle = (-90 + i * 72) * (Math.PI / 180);
        return {
          label,
          x: cx + Math.cos(angle) * r,
          y: cy + Math.sin(angle) * r,
          delay: 0.1 + i * 0.1,
        };
      });
      const spokes = points
        .map((p) => `<line class="v-rule" x1="${cx}" y1="${cy}" x2="${p.x}" y2="${p.y}"/>`)
        .join("");
      const dots = points
        .map((p) => `
        <g class="pop" style="animation-delay:${p.delay}s">
          <circle cx="${p.x}" cy="${p.y}" r="19" fill="#fff" stroke="#0D0D0F" stroke-width="1.4"/>
          <text class="v-mono" x="${p.x - 11}" y="${p.y + 3}">${p.label}</text>
        </g>`)
        .join("");
      return frame(`
        ${grid()}
        <circle class="v-lime" cx="${cx}" cy="${cy}" r="${r}" stroke-dasharray="4 6" opacity=".7"/>
        ${spokes}
        <circle cx="${cx}" cy="${cy}" r="27" fill="#C9F73D" stroke="#0D0D0F" stroke-width="1.4"/>
        <text class="v-mono" x="${cx}" y="${cy + 3}" text-anchor="middle" style="fill:#0D0D0F;font-weight:700">MODEL</text>
        ${dots}
        <text class="v-label" x="40" y="238">Five independent passes, one consolidated review</text>`);
    },

    // 5 — audit + safeguard
    () => frame(`
      ${grid()}
      <rect x="40" y="44" width="148" height="118" rx="2" fill="#fff" stroke="rgba(13,13,15,.28)"/>
      <text class="v-label" x="52" y="62">Peer review</text>
      ${[0, 1, 2].map((i) => `<g class="slide-in" style="animation-delay:${0.2 + i * 0.15}s">
          <line x1="52" y1="${80 + i * 22}" x2="${168 - i * 14}" y2="${80 + i * 22}" stroke="rgba(13,13,15,.28)" stroke-width="5"/>
          <line x1="52" y1="${80 + i * 22}" x2="${120 - i * 10}" y2="${80 + i * 22}" stroke="#0D0D0F" stroke-width="5"/>
        </g>`).join("")}
      <rect x="212" y="44" width="148" height="118" rx="2" fill="#fff" stroke="rgba(13,13,15,.28)"/>
      <text class="v-label" x="224" y="62">Safeguard</text>
      <rect x="224" y="76" width="124" height="7" fill="#EFEDE4"/>
      <rect x="224" y="76" width="86" height="7" fill="#FF2D78" class="blink"/>
      <text class="v-mono" x="224" y="104" style="fill:#D92D20">unsupported claim</text>
      <rect x="224" y="116" width="60" height="20" rx="2" fill="#D92D20"/>
      <text class="v-mono" x="231" y="130" style="fill:#fff">QC FAIL</text>
      <text class="v-label" x="40" y="190">Adversarial pass runs before you see the verdict</text>
      <line class="v-lime" x1="40" y1="200" x2="360" y2="200" stroke-dasharray="6 6" class="blink"/>`),

    // 6 — verdict
    () => {
      const plan = ["Ship CSP + HSTS", "Enforce DMARC", "Publish security.txt"];
      return frame(`
        ${grid()}
        <g transform="translate(56,58)">
          <circle cx="60" cy="60" r="46" fill="none" stroke="#EFEDE4" stroke-width="12"/>
          <circle class="draw v-ink" cx="60" cy="60" r="46" fill="none" stroke="#F5A524" stroke-width="12"
                  stroke-dasharray="200" stroke-dashoffset="200" transform="rotate(-90 60 60)"
                  style="stroke:#F5A524;stroke-dasharray:200;stroke-dashoffset:200;animation:draw 1.4s ease-out forwards"/>
          <text x="60" y="58" text-anchor="middle" style="font-family:var(--font);font-size:26px;font-weight:700;fill:var(--ink)">C</text>
          <text x="60" y="74" text-anchor="middle" class="v-label">29.7</text>
        </g>
        ${plan.map((item, i) => `<g class="pop" style="animation-delay:${0.4 + i * 0.18}s">
            <text class="v-label" x="196" y="${74 + i * 30}">${String(i + 1).padStart(2, "0")}</text>
            <text class="v-strong" x="216" y="${78 + i * 30}">${item}</text>
            <line x1="196" y1="${86 + i * 30}" x2="352" y2="${86 + i * 30}" stroke="rgba(13,13,15,.13)"/>
          </g>`).join("")}
        <g class="pop" style="animation-delay:1s">
          <rect x="196" y="176" width="156" height="24" rx="2" fill="#C9F73D" stroke="#0D0D0F"/>
          <text class="v-mono" x="208" y="192">Export evidence (JSON)</text>
        </g>
        <text class="v-label" x="40" y="238">Score · grade · plan · framework gaps</text>`);
    },
  ];

  /* -------------------------------------------------------------------- steps */
  const STEPS = [
    {
      title: "Authorise the target.",
      body:
        "Every run starts with an explicit attestation. MANTIS only performs read-only probes, and refuses " +
        "government, military and protected infrastructure in code rather than in a policy document. The " +
        "attestation is written to the audit log before a single packet leaves.",
      tags: ["Read-only", "Attestation logged", "Protected domains refused"],
    },
    {
      title: "Collect evidence, not opinions.",
      body:
        "Seven deterministic probes run against the domain: DNS, TLS, response headers, email " +
        "authentication, well-known paths, public credential exposure and dependency advisories. The same " +
        "inputs produce the same output, so two runs are comparable.",
      tags: ["DNS", "TLS", "Headers", "SPF/DKIM/DMARC", "CVEs"],
    },
    {
      title: "Seat the panel.",
      body:
        "MANTIS probes OpenRouter, Groq and Gemini models and seats whichever are genuinely reachable. " +
        "If a model is out of quota it is listed as rejected, with the reason. The panel shrinks honestly " +
        "instead of quietly substituting something else.",
      tags: ["OpenRouter", "Groq", "Gemini", "Honest degradation"],
    },
    {
      title: "Five lenses per model.",
      body:
        "Governance, privacy, application security, infrastructure and supply chain. Each model works the " +
        "lenses independently before consolidating, so a single strong opinion cannot anchor the others. " +
        "Findings are only accepted when they point at collected evidence.",
      tags: ["5 lenses", "Independent", "Evidence-bound"],
    },
    {
      title: "Audit the auditors.",
      body:
        "Peer reviewers grade each model's review and name the disagreements. A separate safeguard agent " +
        "hunts unsupported claims, contradictions between models and prompt-injection risk, then returns " +
        "runtime guardrails. A failing panel is reported as failing.",
      tags: ["Peer review", "Safeguard agent", "QC verdict"],
    },
    {
      title: "One decision you can defend.",
      body:
        "You get a risk score, a grade, a ranked remediation plan with owners and effort, and the framework " +
        "gaps it implies. Every claim carries its evidence, and the whole report exports as JSON for your " +
        "own records.",
      tags: ["Risk score", "Ranked plan", "Framework gaps", "JSON export"],
    },
  ];

  /* -------------------------------------------------------------------- state */
  const PARAMS = new URLSearchParams(location.search);
  const MODE = PARAMS.get("welcome") === "1" ? "welcome" : PARAMS.get("replay") === "1" ? "replay" : "public";
  const DURATION = 9000;
  const LAST_DURATION = MODE === "welcome" ? 12000 : DURATION;
  const RING_LENGTH = 106.8;

  let index = 0;
  let paused = false;
  let startedAt = 0;
  let raf = null;
  let finished = false;

  const bar = $("#bar");
  const dots = $("#dots");
  const ring = $("#ring");
  const copy = $("#copy");

  function markSeen() {
    return fetch("/api/auth/tutorial-seen", { method: "POST", credentials: "same-origin" }).catch(() => null);
  }

  function enterConsole() {
    if (finished) return;
    finished = true;
    cancelAnimationFrame(raf);
    markSeen().finally(() => {
      location.href = "/app";
    });
  }

  /* Configure the chrome for the mode we were opened in. */
  async function setupMode() {
    let user = null;
    try {
      const res = await fetch("/api/auth/me", { credentials: "same-origin" });
      if (res.ok) user = (await res.json()).user;
    } catch (_) {
      /* anonymous visitor: the public walkthrough keeps the signup CTA */
    }

    if (!user) return;

    $("#brand").href = "/app";
    $("#cta").textContent = "Skip to the console";
    $("#cta").href = "/app";

    if (MODE === "welcome") {
      $("#welcome-slot").append(
        el("span", { class: "welcome-chip" },
          el("i", { class: "dot" }),
          "First run · plays automatically"));
    }
  }

  function paintDots() {
    dots.replaceChildren(...STEPS.map((_, i) =>
      el("i", {
        class: i === index ? "on" : "",
        title: "Step " + (i + 1),
        onclick: () => go(i),
      })));
  }

  function duration() {
    return index === STEPS.length - 1 ? LAST_DURATION : DURATION;
  }

  function render() {
    const step = STEPS[index];
    $("#step-no").textContent = String(index + 1).padStart(2, "0") + " / " + String(STEPS.length).padStart(2, "0");
    $("#step-title").textContent = step.title;
    $("#step-body").textContent = step.body;
    $("#step-tags").replaceChildren(...step.tags.map((tag) => el("span", { class: "tag", text: tag })));
    $("#stage").innerHTML = visuals[index]();
    paintDots();

    // Restart the copy animation so the words arrive with the artwork.
    copy.classList.remove("tut-step");
    void copy.offsetWidth;
    copy.classList.add("tut-step");

    const last = index === STEPS.length - 1;
    $("#foot-note").innerHTML = last && MODE === "welcome"
      ? "Opening the console when this step finishes"
      : 'Use <span class="kbd">←</span> <span class="kbd">→</span> to move · <span class="kbd">space</span> to pause';

    startedAt = performance.now();
    bar.style.width = "0%";
    ring.style.strokeDashoffset = String(RING_LENGTH);
  }

  function go(next) {
    index = (next + STEPS.length) % STEPS.length;
    render();
  }

  function tick(now) {
    if (!paused) {
      const progress = (now - startedAt) / duration();
      const clamped = Math.min(1, progress);
      bar.style.width = clamped * 100 + "%";
      ring.style.strokeDashoffset = String(RING_LENGTH * (1 - clamped));
      if (progress >= 1) {
        if (MODE === "welcome" && index === STEPS.length - 1) {
          enterConsole();
          return;
        }
        go(index + 1);
      }
    } else {
      startedAt = now - (parseFloat(bar.style.width || "0") / 100) * duration();
    }
    raf = requestAnimationFrame(tick);
  }

  function togglePause() {
    paused = !paused;
    $("#pause").textContent = paused ? "Play" : "Pause";
  }

  $("#next").addEventListener("click", () => go(index + 1));
  $("#prev").addEventListener("click", () => go(index - 1));
  $("#pause").addEventListener("click", togglePause);
  $("#cta").addEventListener("click", (event) => {
    if (MODE === "welcome") {
      event.preventDefault();
      enterConsole();
    }
  });

  document.addEventListener("keydown", (event) => {
    if (event.key === "ArrowRight") go(index + 1);
    if (event.key === "ArrowLeft") go(index - 1);
    if (event.key === " ") {
      event.preventDefault();
      togglePause();
    }
    if (event.key === "Escape" && MODE === "welcome") enterConsole();
  });

  document.addEventListener("visibilitychange", () => {
    if (document.hidden) {
      paused = true;
      $("#pause").textContent = "Play";
    }
  });

  window.addEventListener("beforeunload", () => cancelAnimationFrame(raf));

  setupMode().finally(() => {
    render();
    raf = requestAnimationFrame(tick);
  });
})();
