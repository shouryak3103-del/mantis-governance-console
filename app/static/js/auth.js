/* Login / signup form handling. */
(function () {
  "use strict";
  const { api, $ } = window.M;

  const loginForm = $("#login-form");
  const signupForm = $("#signup-form");
  const form = loginForm || signupForm;
  if (!form) return;

  const errorBox = $("#form-error");
  const submit = $("#submit");

  function fail(message) {
    errorBox.textContent = message;
    errorBox.classList.add("show");
  }

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    errorBox.classList.remove("show");
    const payload = {
      email: ($("#email").value || "").trim(),
      password: $("#password").value || "",
    };
    if (!payload.email || !payload.password) {
      fail("Enter your email and password.");
      return;
    }
    if (signupForm) payload.name = ($("#name").value || "").trim();

    submit.disabled = true;
    const original = submit.textContent;
    submit.textContent = loginForm ? "Signing in…" : "Creating…";
    try {
      const result = await api(loginForm ? "/api/auth/login" : "/api/auth/signup", { method: "POST", body: payload });
      // First run goes to the walkthrough; it plays hands-free and drops the user in the console.
      const fresh = result && result.user && result.user.tutorial_seen === false;
      location.href = fresh ? "/tutorial?welcome=1" : "/app";
    } catch (err) {
      fail(err.message);
      submit.disabled = false;
      submit.textContent = original;
    }
  });
})();
