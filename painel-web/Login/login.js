/* Login do AEGIS.
 * Nada de senha em localStorage: o servidor devolve um cookie HttpOnly e um
 * cookie CSRF legível. O segundo fator (Cisco Duo) é obrigatório no cadastro
 * e na entrada; a recuperação também usa o Duo.
 */
(function () {
  "use strict";

  const loginForm = document.getElementById("login-form");
  const loginBtn = document.getElementById("login-btn");
  const loginMsg = document.getElementById("login-msg");
  const loginDuoForm = document.getElementById("login-duo-form");
  const loginDuoBtn = document.getElementById("login-duo-btn");
  const loginDuoPushBtn = document.getElementById("login-duo-push");
  const loginDuoMsg = document.getElementById("login-duo-msg");
  const loginDuoEnrollForm = document.getElementById("login-duo-enroll");
  const loginDuoEnrollMsg = document.getElementById("login-duo-enroll-msg");
  const loginDuoEnrollLink = document.getElementById("login-duo-enroll-link");
  const loginDuoEnrollA = document.getElementById("login-duo-enroll-a");
  const registerForm = document.getElementById("register-form");
  const registerBtn = document.getElementById("register-btn");
  const registerMsg = document.getElementById("register-msg");
  const registerDuoForm = document.getElementById("register-duo-form");
  const registerDuoBtn = document.getElementById("register-duo-btn");
  const registerDuoPush = document.getElementById("register-duo-push");
  const registerDuoResend = document.getElementById("register-duo-resend");
  const registerDuoMsg = document.getElementById("register-duo-msg");
  const registerDuoQrBox = document.getElementById("register-duo-qr-box");
  const registerDuoQr = document.getElementById("register-duo-qr");
  const registerDuoQrInfo = document.getElementById("register-duo-qr-info");
  const recoveryForm = document.getElementById("recovery-form");
  const recoveryBtn = document.getElementById("recovery-btn");
  const recoveryMsg = document.getElementById("recovery-msg");
  const setupMsg = document.getElementById("setup-msg");

  let loginChallenge = "";
  let registerUsername = "";

  function setMsg(el, text, ok) {
    el.textContent = text || "";
    el.className = "login-msg" + (ok ? " ok" : "");
  }

  function show(name) {
    const forms = {
      login: loginForm,
      duo: loginDuoForm,
      duoEnroll: loginDuoEnrollForm,
      register: registerForm,
      registerDuo: registerDuoForm,
      recovery: recoveryForm,
    };
    for (const form of Object.values(forms)) form.hidden = true;
    forms[name].hidden = false;
  }

  function safeNext() {
    const next = new URLSearchParams(window.location.search).get("next");
    if (next && next.startsWith("/") && !next.startsWith("//")) return next;
    return "/";
  }

  async function request(method, path, body) {
    const res = await fetch(path, {
      method,
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: body ? JSON.stringify(body) : undefined,
      cache: "no-store",
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const err = new Error(data.error || "falha (" + res.status + ")");
      err.status = res.status;
      err.code = data.code;
      err.data = data;
      throw err;
    }
    return data;
  }

  async function checkSession() {
    try {
      const data = await request("GET", "/api/auth/session");
      if (data.authenticated) {
        window.location.replace(safeNext());
        return;
      }
      if (data.needs_setup) {
        setupMsg.hidden = false;
        setupMsg.textContent =
          "Nenhum usuário cadastrado. No servidor, rode: " +
          "sudo python3 manage.py create-admin --username admin --email admin@local";
      }
    } catch (_) {
      /* servidor fora do ar: o formulário continua visível */
    }
  }

  loginForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    setMsg(loginMsg, "");
    loginBtn.disabled = true;
    const label = loginBtn.querySelector("span");
    const original = label.textContent;
    label.textContent = " Entrando... ";
    try {
      const data = await request("POST", "/api/auth/login", {
        username: document.getElementById("username").value.trim(),
        password: document.getElementById("password").value,
      });
      if (data.next === "duo") {
        loginChallenge = data.challenge;
        document.getElementById("login-duo-code").value = "";
        setMsg(
          loginDuoMsg,
          "Senha correta. Confirme o segundo fator no Duo.",
          true,
        );
        show("duo");
        document.getElementById("login-duo-code").focus();
        return;
      }
      if (data.user && data.user.mfa_state === "pending") {
        // Sessão restrita: a página /duo gera o QR e valida o código.
        window.location.replace("/duo");
        return;
      }
      window.location.replace(safeNext());
    } catch (err) {
      if (err.code === "duo_pending") {
        loginDuoEnrollMsg.textContent =
          err.message ||
          "Esta conta ainda não concluiu o registro no Cisco Duo.";
        loginDuoEnrollLink.hidden = false;
        show("duoEnroll");
        return;
      }
      setMsg(loginMsg, err.message, false);
      document.getElementById("password").value = "";
    } finally {
      loginBtn.disabled = false;
      label.textContent = original;
    }
  });

  async function finishDuoLogin(push) {
    if (!loginChallenge) {
      show("login");
      return;
    }
    setMsg(loginDuoMsg, push ? "Enviando push…" : "Validando com o Duo…", true);
    loginDuoBtn.disabled = true;
    loginDuoPushBtn.disabled = true;
    try {
      await request("POST", "/api/auth/login/duo", {
        challenge: loginChallenge,
        passcode: push ? "" : document.getElementById("login-duo-code").value.trim(),
        push: !!push,
      });
      window.location.replace(safeNext());
    } catch (err) {
      setMsg(loginDuoMsg, err.message, false);
      if (err.code === "invalid_challenge" || err.code === "too_many_attempts") {
        loginChallenge = "";
        window.setTimeout(() => {
          show("login");
          setMsg(loginMsg, "Faça login novamente.", false);
        }, 1600);
      }
    } finally {
      loginDuoBtn.disabled = false;
      loginDuoPushBtn.disabled = false;
    }
  }

  loginDuoForm.addEventListener("submit", (event) => {
    event.preventDefault();
    finishDuoLogin(false);
  });

  loginDuoPushBtn.addEventListener("click", () => finishDuoLogin(true));

  document.getElementById("login-duo-back").addEventListener("click", () => {
    loginChallenge = "";
    show("login");
    setMsg(loginMsg, "");
    document.getElementById("username").focus();
  });

  document
    .getElementById("login-duo-enroll-back")
    .addEventListener("click", () => {
      show("login");
      setMsg(loginMsg, "Depois de registrar o Duo, entre novamente.", "");
      document.getElementById("username").focus();
    });

  document.getElementById("recovery-toggle").addEventListener("click", () => {
    show("recovery");
    setMsg(recoveryMsg, "");
    document.getElementById("recovery-username").focus();
  });

  document.getElementById("recovery-back").addEventListener("click", () => {
    show("login");
    setMsg(loginMsg, "");
    document.getElementById("username").focus();
  });

  document.getElementById("register-toggle").addEventListener("click", () => {
    show("register");
    setMsg(registerMsg, "");
    document.getElementById("register-username").focus();
  });

  document.getElementById("register-back").addEventListener("click", () => {
    show("login");
    setMsg(loginMsg, "");
    document.getElementById("username").focus();
  });

  registerForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    setMsg(registerMsg, "");
    registerBtn.disabled = true;
    const label = registerBtn.querySelector("span");
    const original = label.textContent;
    label.textContent = " Criando... ";
    try {
      const data = await request("POST", "/api/auth/register", {
        username: document.getElementById("register-username").value.trim(),
        email: document.getElementById("register-email").value.trim(),
        password: document.getElementById("register-password").value,
      });
      registerUsername = (data.user && data.user.username) || "";
      registerForm.reset();
      if (data.next === "duo_verify") {
        setMsg(
          registerDuoMsg,
          data.warning || data.message || "Confirme o Duo.",
          !data.warning,
        );
        if (typeof data.qr === "string" && data.qr.startsWith("data:image/")) {
          registerDuoQr.src = data.qr;
          registerDuoQrBox.hidden = false;
          const minutes = Math.round((data.qr_expires_in || 600) / 60);
          registerDuoQrInfo.textContent =
            "QR válido por " + minutes + " min · escaneie com o Duo Mobile";
        } else {
          registerDuoQrBox.hidden = true;
          registerDuoQr.removeAttribute("src");
          registerDuoQrInfo.textContent = "";
        }
        show("registerDuo");
        document.getElementById("register-duo-code").focus();
        return;
      }
      if (data.next === "login" || data.next === "approval") {
        const liberada = data.next === "login";
        setMsg(
          registerMsg,
          data.message ||
            (liberada
              ? "Conta criada. Faça login com usuário e senha."
              : "Conta criada. Aguardando aprovação do administrador."),
          true,
        );
        window.setTimeout(() => {
          show("login");
          setMsg(loginMsg, liberada || data.is_active
            ? "Conta criada. Faça login com usuário e senha."
            : "Conta criada. Aguarde a aprovação e faça login.", true);
          document.getElementById("username").focus();
        }, 1800);
        return;
      }
      setMsg(registerMsg, data.message || "Conta criada.", true);
      window.setTimeout(() => {
        show("login");
        setMsg(loginMsg, "Conta criada. Faça login.", true);
      }, 1800);
    } catch (err) {
      setMsg(registerMsg, err.message, false);
    } finally {
      registerBtn.disabled = false;
      label.textContent = original;
    }
  });

  async function finishRegisterDuo(push) {
    if (!registerUsername) return;
    setMsg(registerDuoMsg, push ? "Enviando push…" : "", true);
    registerDuoBtn.disabled = true;
    registerDuoPush.disabled = true;
    try {
      const data = await request("POST", "/api/auth/register/verify", {
        username: registerUsername,
        passcode: push
          ? ""
          : document.getElementById("register-duo-code").value.trim(),
        push: !!push,
      });
      setMsg(registerDuoMsg, data.message || "Duo confirmado.", true);
      const liberada = data.is_active !== false;
      window.setTimeout(() => {
        show("login");
        setMsg(
          loginMsg,
          liberada
            ? "Duo confirmado. Entre com seu usuário e senha."
            : "Duo confirmado. Aguarde a aprovação do administrador.",
          true,
        );
        if (liberada) document.getElementById("username").focus();
      }, 2200);
    } catch (err) {
      setMsg(registerDuoMsg, err.message, false);
    } finally {
      registerDuoBtn.disabled = false;
      registerDuoPush.disabled = false;
    }
  }

  registerDuoForm.addEventListener("submit", (event) => {
    event.preventDefault();
    finishRegisterDuo(false);
  });

  registerDuoPush.addEventListener("click", () => finishRegisterDuo(true));

  registerDuoResend.addEventListener("click", async () => {
    if (!registerUsername) return;
    registerDuoResend.disabled = true;
    setMsg(registerDuoMsg, "Gerando novo QR code…", true);
    try {
      const data = await request("POST", "/api/auth/register/resend", {
        username: registerUsername,
      });
      if (typeof data.qr === "string" && data.qr.startsWith("data:image/")) {
        registerDuoQr.src = data.qr;
        registerDuoQrBox.hidden = false;
        const minutes = Math.round((data.qr_expires_in || 600) / 60);
        registerDuoQrInfo.textContent =
          "QR válido por " + minutes + " min · escaneie com o Duo Mobile";
      }
      setMsg(registerDuoMsg, data.message || "Novo QR code gerado.", true);
    } catch (err) {
      setMsg(registerDuoMsg, err.message, false);
    } finally {
      registerDuoResend.disabled = false;
    }
  });

  document.getElementById("register-duo-back").addEventListener("click", () => {
    registerDuoQrBox.hidden = true;
    show("login");
    setMsg(loginMsg, "");
    document.getElementById("username").focus();
  });

  recoveryForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    setMsg(recoveryMsg, "");
    recoveryBtn.disabled = true;
    const label = recoveryBtn.querySelector("span");
    const original = label.textContent;
    label.textContent = " Verificando... ";
    try {
      const username = document.getElementById("recovery-username").value.trim();
      const passcode = document.getElementById("recovery-code").value.trim();
      const newPassword = document.getElementById("recovery-password").value;

      const start = await request("POST", "/api/auth/recovery/start", {
        username: username,
      });
      setMsg(recoveryMsg, "Código enviado. Validando com o Duo...", true);
      await request("POST", "/api/auth/recovery/verify", {
        token: start.token,
        passcode: passcode,
      });
      setMsg(recoveryMsg, "Duo aprovado. Gravando nova senha...", true);
      await request("POST", "/api/auth/recovery/complete", {
        token: start.token,
        new_password: newPassword,
      });
      recoveryForm.reset();
      setMsg(
        recoveryMsg,
        "Senha redefinida. Você já pode entrar com a nova senha.",
        true,
      );
      window.setTimeout(() => {
        show("login");
        setMsg(loginMsg, "Senha redefinida. Faça login.", true);
      }, 1500);
    } catch (err) {
      setMsg(recoveryMsg, err.message, false);
    } finally {
      recoveryBtn.disabled = false;
      label.textContent = original;
    }
  });

  checkSession();
})();
