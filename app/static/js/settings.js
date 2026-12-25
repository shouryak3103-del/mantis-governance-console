/* Settings: account, providers, session. */
(function () {
  "use strict";
  const { el, api, date, $ } = window.M;

  async function boot() {
    const user = await window.M.mountShell({ active: "/app/settings", title: "Settings", sub: "Account and providers" });
    if (!user) return;

    $("#account").replaceChildren(
      el("dt", { text: "Name" }), el("dd", { text: user.name || "—" }),
      el("dt", { text: "Email" }), el("dd", { text: user.email }),
      el("dt", { text: "Account ID" }), el("dd", { class: "mono tiny", text: user.id }),
      el("dt", { text: "Walkthrough" }),
      el("dd", { class: "small", text: user.tutorial_seen ? "Watched" : "Plays on next sign-in" })
    );

    try {
      const health = await api("/api/health");
      $("#providers").replaceChildren(
        ...Object.entries(health.providers).map(([name, p]) =>
          el("div", { class: "provider-row" },
            el("div", { class: "provider-name", style: { textTransform: "capitalize" }, text: name }),
            (() => { const st = providerState(p); return el("span", { class: "tag " + st.cls },
              el("i", { class: "dot" + (st.pulse ? " pulse" : "") }), st.label); })(),
            el("div", { class: "provider-reason", text: p.reason || "" })))
      );
    } catch (err) {
      $("#providers").replaceChildren(el("div", { class: "empty", text: err.message }));
    }

    $("#signout").addEventListener("click", async () => {
      await api("/api/auth/logout", { method: "POST" });
      location.href = "/";
    });
  }

  boot();
})();
