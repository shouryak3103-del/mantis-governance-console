/* Landing page: projected point-sphere instrument, provider state, lens index. */
(function () {
  "use strict";
  const { el, api } = window.M;

  /* --------------------------------------------------------------- ticker */
  const tickerItems = [
    "TLS posture", "SPF · DKIM · DMARC", "Security headers", "Exposed paths",
    "Dependency CVEs", "Credential exposure", "EU AI Act", "NIST AI RMF",
    "ISO/IEC 42001", "OWASP LLM Top 10", "CIS Controls", "NIST SSDF",
  ];
  const track = document.getElementById("ticker");
  if (track) {
    const run = tickerItems.map((t) => `<span>${t}</span>`).join("");
    track.innerHTML = run + run;
  }

  /* ---------------------------------------------------------- sphere canvas */
  const canvas = document.getElementById("orbit");
  const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  if (canvas) {
    const ctx = canvas.getContext("2d");
    let width = 0;
    let height = 0;
    let dpr = 1;

    const POINTS = 240;
    const points = [];
    for (let i = 0; i < POINTS; i += 1) {
      const y = 1 - (i / (POINTS - 1)) * 2;
      const radius = Math.sqrt(Math.max(0, 1 - y * y));
      const theta = i * Math.PI * (3 - Math.sqrt(5));
      points.push({ x: Math.cos(theta) * radius, y, z: Math.sin(theta) * radius, hot: Math.random() < 0.16 });
    }

    const INK = "13,13,15";
    const LIME = "201,247,61";
    const MAGENTA = "255,45,120";

    function resize() {
      const box = canvas.getBoundingClientRect();
      dpr = Math.min(window.devicePixelRatio || 1, 2);
      width = box.width;
      height = box.height;
      canvas.width = Math.round(width * dpr);
      canvas.height = Math.round(height * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    }

    function project(p, rotY, tilt) {
      const cosY = Math.cos(rotY);
      const sinY = Math.sin(rotY);
      const x1 = p.x * cosY - p.z * sinY;
      const z1 = p.x * sinY + p.z * cosY;
      const cosT = Math.cos(tilt);
      const sinT = Math.sin(tilt);
      const y2 = p.y * cosT - z1 * sinT;
      const z2 = p.y * sinT + z1 * cosT;
      const fov = 3.4;
      const scale = fov / (fov + z2);
      return { x: x1 * scale, y: y2 * scale, z: z2, s: scale };
    }

    const pings = [];

    function frame(t) {
      const cx = width / 2;
      const cy = height / 2;
      const R = Math.min(width, height) * 0.36;
      const rotY = t * 0.00016;
      const tilt = -0.36 + Math.sin(t * 0.00021) * 0.06;

      ctx.clearRect(0, 0, width, height);

      // latitude rings
      ctx.lineWidth = 1;
      for (let lat = -60; lat <= 60; lat += 30) {
        const phi = (lat * Math.PI) / 180;
        ctx.beginPath();
        for (let lon = 0; lon <= 360; lon += 6) {
          const lam = (lon * Math.PI) / 180;
          const p = { x: Math.cos(phi) * Math.cos(lam), y: Math.sin(phi), z: Math.cos(phi) * Math.sin(lam) };
          const q = project(p, rotY, tilt);
          const px = cx + q.x * R;
          const py = cy + q.y * R;
          if (lon === 0) ctx.moveTo(px, py);
          else ctx.lineTo(px, py);
        }
        ctx.strokeStyle = `rgba(${INK},0.10)`;
        ctx.stroke();
      }

      // meridians
      for (let lon = 0; lon < 180; lon += 30) {
        const lam = (lon * Math.PI) / 180;
        ctx.beginPath();
        for (let lat = -90; lat <= 90; lat += 4) {
          const phi = (lat * Math.PI) / 180;
          const p = { x: Math.cos(phi) * Math.cos(lam), y: Math.sin(phi), z: Math.cos(phi) * Math.sin(lam) };
          const q = project(p, rotY, tilt);
          const px = cx + q.x * R;
          const py = cy + q.y * R;
          if (lat === -90) ctx.moveTo(px, py);
          else ctx.lineTo(px, py);
        }
        ctx.strokeStyle = `rgba(${INK},0.07)`;
        ctx.stroke();
      }

      // sweeping meridian in accent
      const sweep = ((t * 0.00035) % (Math.PI * 2));
      ctx.beginPath();
      for (let lat = -90; lat <= 90; lat += 3) {
        const phi = (lat * Math.PI) / 180;
        const p = { x: Math.cos(phi) * Math.cos(sweep), y: Math.sin(phi), z: Math.cos(phi) * Math.sin(sweep) };
        const q = project(p, rotY, tilt);
        const px = cx + q.x * R;
        const py = cy + q.y * R;
        if (lat === -90) ctx.moveTo(px, py);
        else ctx.lineTo(px, py);
      }
      ctx.strokeStyle = `rgba(${LIME},0.95)`;
      ctx.lineWidth = 2;
      ctx.stroke();
      ctx.lineWidth = 1;

      // points
      for (const p of points) {
        const q = project(p, rotY, tilt);
        const px = cx + q.x * R;
        const py = cy + q.y * R;
        const depth = (1 - q.z) / 2;
        const size = 0.9 + q.s * 1.9;
        if (p.hot) {
          ctx.fillStyle = `rgba(${LIME},${0.35 + depth * 0.6})`;
        } else {
          ctx.fillStyle = `rgba(${INK},${0.10 + depth * 0.45})`;
        }
        ctx.beginPath();
        ctx.arc(px, py, size, 0, Math.PI * 2);
        ctx.fill();
      }

      // detection pings
      if (!reduce && Math.random() < 0.02) {
        const p = points[Math.floor(Math.random() * points.length)];
        const q = project(p, rotY, tilt);
        pings.push({ x: cx + q.x * R, y: cy + q.y * R, born: t });
      }
      for (let i = pings.length - 1; i >= 0; i -= 1) {
        const ping = pings[i];
        const age = (t - ping.born) / 1400;
        if (age > 1) {
          pings.splice(i, 1);
          continue;
        }
        ctx.beginPath();
        ctx.arc(ping.x, ping.y, 4 + age * 26, 0, Math.PI * 2);
        ctx.strokeStyle = `rgba(${MAGENTA},${(1 - age) * 0.8})`;
        ctx.lineWidth = 1.4;
        ctx.stroke();
        ctx.lineWidth = 1;
      }

      // horizon rule
      ctx.beginPath();
      ctx.moveTo(cx - R * 1.28, cy);
      ctx.lineTo(cx + R * 1.28, cy);
      ctx.strokeStyle = `rgba(${INK},0.16)`;
      ctx.setLineDash([2, 5]);
      ctx.stroke();
      ctx.setLineDash([]);

      if (!reduce) requestAnimationFrame(frame);
    }

    resize();
    window.addEventListener("resize", resize);
    if (reduce) {
      frame(0);
    } else {
      requestAnimationFrame(frame);
    }
  }

  /* ------------------------------------------------------------ providers */
  async function renderProviders() {
    const host = document.getElementById("provider-list");
    if (!host) return;
    try {
      const health = await api("/api/health");
      host.replaceChildren(
        ...Object.entries(health.providers).map(([name, p]) =>
          el("div", { class: "provider-row" },
            el("div", { class: "provider-name", text: name === "openrouter" ? "OpenRouter" : name === "groq" ? "Groq" : "Gemini" }),
            (() => { const st = providerState(p); return el("span", { class: "tag " + st.cls },
              el("i", { class: "dot" + (st.pulse ? " pulse" : "") }), st.label); })(),
            el("div", { class: "provider-reason", text: p.reason || "" })))
      );
    } catch (err) {
      host.replaceChildren(el("div", { class: "empty", text: "Provider state unavailable: " + err.message }));
    }
  }

  /* ---------------------------------------------------------------- lenses */
  async function renderLenses() {
    const host = document.getElementById("lens-grid");
    if (!host) return;
    try {
      const health = await api("/api/health");
      host.replaceChildren(
        ...health.lenses.map((lens, i) =>
          el("div", { class: "evidence-card" },
            el("div", { class: "k", text: String(i + 1).padStart(2, "0") + " · " + lens.key }),
            el("div", { class: "v", text: lens.name }),
            el("div", { class: "d", text: lens.focus }),
            el("div", { style: { marginTop: "10px", display: "flex", gap: "5px", flexWrap: "wrap" } },
              ...lens.frameworks.map((f) => el("span", { class: "tag", style: { fontSize: "8.5px" }, text: f })))))
      );
    } catch (_) {
      host.replaceChildren();
    }
  }

  renderProviders();
  renderLenses();

  window.M.revealOnScroll();
})();
