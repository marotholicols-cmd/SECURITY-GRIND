(() => {
  const authScreen = document.getElementById("authScreen");
  const emailForm = document.getElementById("emailForm");
  const otpForm = document.getElementById("otpForm");
  const mfaForm = document.getElementById("mfaForm");
  const message = document.getElementById("authMessage");
  const configWarning = document.getElementById("authConfigWarning");
  let email = "";
  let stage = "email";

  function showMessage(text, isError = false) {
    message.textContent = text;
    message.classList.toggle("error", isError);
  }

  function showStage(nextStage) {
    stage = nextStage;
    emailForm.hidden = nextStage !== "email";
    otpForm.hidden = nextStage !== "otp";
    mfaForm.hidden = nextStage !== "mfa";
    const labels = {
      email: ["EMAIL VERIFICATION REQUIRED", "Verify your email"],
      otp: ["STEP 1 OF 2 · EMAIL", "Check your email"],
      mfa: ["STEP 2 OF 2 · AUTHENTICATOR", "Complete multi-factor sign-in"],
    };
    document.getElementById("authStepText").textContent = labels[nextStage][0];
    document.getElementById("authTitle").textContent = labels[nextStage][1];
    if (nextStage === "otp" || nextStage === "mfa") {
      document.getElementById("authHelp").textContent = `Signing in as ${email}`;
    }
    if (nextStage === "email") {
      document.getElementById("authHelp").textContent = "Enter an email you can access. New accounts are created after email verification; an authenticator app is also required.";
    }
  }

  async function request(url, body) {
    const response = await fetch(url, {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    const result = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(result.error || `Request failed (${response.status}).`);
    return result;
  }

  function showMfaState(result) {
    showStage("mfa");
    document.getElementById("verifiedEmail").textContent = email;
    const enroll = result.stage === "mfa-enroll";
    document.getElementById("enrollInstructions").hidden = !enroll;
    document.getElementById("challengeInstructions").hidden = enroll;
    document.getElementById("totpSecret").textContent = enroll ? result.enrollment?.secret || "" : "";
    document.getElementById("totpSecret").parentElement.hidden = !enroll;
    document.getElementById("totpCode").value = "";
    document.getElementById("totpCode").focus();
    showMessage(enroll ? "Email verified. Add the setup key to your authenticator app." : "Email verified. Complete the authenticator check.");
  }

  function enterPortal(userEmail, isAdmin = false) {
    document.body.classList.add("authenticated");
    document.body.classList.toggle("portal-admin", isAdmin);
    document.getElementById("metricsNav").hidden = !isAdmin;
    document.getElementById("signedInEmail").textContent = userEmail || email;
    authScreen.setAttribute("aria-hidden", "true");
    showMessage("");
    window.dispatchEvent(new CustomEvent("grinders:authenticated", {
      detail: { email: userEmail || email, isAdmin },
    }));
  }

  async function restoreSession() {
    try {
      const configResponse = await fetch("/api/config", { credentials: "same-origin", cache: "no-store" });
      if (!configResponse.ok) throw new Error("Could not check the authentication configuration.");
      const config = await configResponse.json();
      if (!config.configured) {
        configWarning.hidden = false;
        emailForm.querySelectorAll("input,button").forEach(control => { control.disabled = true; });
        showMessage("The portal is locked until the backend is configured.", true);
        return;
      }

      const sessionResponse = await fetch("/api/session", { credentials: "same-origin", cache: "no-store" });
      const session = await sessionResponse.json();
      if (!sessionResponse.ok) throw new Error(session.error || "Could not check your session.");
      if (session.authenticated) {
        enterPortal(session.email, session.isAdmin);
        return;
      }
      if (session.stage === "mfa-enroll" || session.stage === "mfa-challenge") {
        email = session.email;
        showMfaState(session);
      }
    } catch (error) {
      showMessage(error.message || "Authentication service is unavailable.", true);
    }
  }

  emailForm.addEventListener("submit", async event => {
    event.preventDefault();
    const button = document.getElementById("sendOtpButton");
    email = document.getElementById("authEmail").value.trim().toLowerCase();
    button.disabled = true;
    showMessage("Requesting a one-time code…");
    try {
      await request("/api/auth/otp", { email });
      showStage("otp");
      document.getElementById("otpCode").focus();
      showMessage("If this address can receive email, a verification code has been sent.");
    } catch (error) {
      showMessage(error.message, true);
    } finally {
      button.disabled = false;
    }
  });

  otpForm.addEventListener("submit", async event => {
    event.preventDefault();
    const button = document.getElementById("verifyOtpButton");
    button.disabled = true;
    showMessage("Verifying email code…");
    try {
      const result = await request("/api/auth/verify-otp", {
        email,
        token: document.getElementById("otpCode").value.trim(),
      });
      showMfaState(result);
    } catch (error) {
      showMessage(error.message, true);
    } finally {
      button.disabled = false;
    }
  });

  mfaForm.addEventListener("submit", async event => {
    event.preventDefault();
    const button = document.getElementById("verifyMfaButton");
    button.disabled = true;
    showMessage("Verifying authenticator…");
    try {
      const result = await request("/api/auth/mfa/complete", {
        code: document.getElementById("totpCode").value.trim(),
      });
      enterPortal(email, result.isAdmin);
    } catch (error) {
      showMessage(error.message, true);
      document.getElementById("totpCode").select();
    } finally {
      button.disabled = false;
    }
  });

  document.getElementById("backToEmail").addEventListener("click", () => {
    document.getElementById("otpCode").value = "";
    showStage("email");
    showMessage("");
  });

  document.getElementById("restartAuth").addEventListener("click", async () => {
    try {
      await request("/api/auth/logout", {});
    } catch (error) {
      showMessage(error.message, true);
      return;
    }
    email = "";
    document.getElementById("authEmail").value = "";
    document.getElementById("otpCode").value = "";
    showStage("email");
    showMessage("");
  });

  document.getElementById("logoutButton").addEventListener("click", async () => {
    const button = document.getElementById("logoutButton");
    button.disabled = true;
    try {
      await request("/api/auth/logout", {});
      document.body.classList.remove("authenticated");
      document.body.classList.remove("portal-admin");
      document.getElementById("metricsNav").hidden = true;
      authScreen.removeAttribute("aria-hidden");
      email = "";
      document.getElementById("authEmail").value = "";
      document.getElementById("otpCode").value = "";
      document.getElementById("totpCode").value = "";
      showStage("email");
      showMessage("You have signed out.");
    } catch (error) {
      showToast(error.message || "Could not end the session.");
    } finally {
      button.disabled = false;
    }
  });

  showStage("email");
  restoreSession();
})();
