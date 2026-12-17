(() => {
  const b64uDecode = (str) => {
    const pad = "=".repeat((4 - (str.length % 4)) % 4);
    const b64 = (str + pad).replace(/-/g, "+").replace(/_/g, "/");
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  };

  const b64uEncode = (buf) => {
    const bytes = new Uint8Array(buf);
    let bin = "";
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  };

  const setStatus = (el, msg, isErr) => {
    if (!el) return;
    el.textContent = msg;
    el.hidden = !msg;
    el.className = isErr ? "form-error" : "form-note";
  };

  const regBtn = document.getElementById("btn-add-passkey");
  if (regBtn) {
    const statusEl = document.getElementById("passkey-status");
    const labelEl = document.getElementById("passkey-label");
    if (!window.PublicKeyCredential) {
      regBtn.disabled = true;
      setStatus(statusEl, "WebAuthn passkeys require HTTPS or localhost in a modern browser.", false);
    }
    regBtn.addEventListener("click", async () => {
      setStatus(statusEl, "", false);
      try {
        const res = await fetch(regBtn.dataset.beginUrl, { method: "POST" });
        const opts = await res.json();
        if (!res.ok) throw new Error(opts.error || "Could not start passkey setup.");
        const challenge = opts.challenge;
        opts.challenge = b64uDecode(opts.challenge);
        opts.user.id = b64uDecode(opts.user.id);
        if (Array.isArray(opts.excludeCredentials)) {
          opts.excludeCredentials = opts.excludeCredentials.map((c) => ({ ...c, id: b64uDecode(c.id) }));
        }
        const cred = await navigator.credentials.create({ publicKey: opts });
        const payload = {
          challenge,
          label: labelEl ? labelEl.value.trim() : "Passkey",
          credential: {
            id: cred.id,
            rawId: b64uEncode(cred.rawId),
            type: cred.type,
            response: {
              clientDataJSON: b64uEncode(cred.response.clientDataJSON),
              attestationObject: b64uEncode(cred.response.attestationObject),
            },
          },
        };
        const fin = await fetch(regBtn.dataset.completeUrl, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        });
        const out = await fin.json();
        if (!fin.ok) throw new Error(out.error || "Passkey verification failed.");
        window.location.href = `${window.location.pathname}?saved=passkey_added#twofa`;
      } catch (err) {
        setStatus(statusEl, err && err.message ? err.message : "Passkey registration cancelled.", true);
      }
    });
  }

  const loginBtn = document.getElementById("btn-passkey-login");
  if (loginBtn) {
    const statusEl = document.getElementById("passkey-login-status");
    const emailEl = document.getElementById("email");
    if (!window.PublicKeyCredential) {
      loginBtn.hidden = true;
    }
    loginBtn.addEventListener("click", async () => {
      setStatus(statusEl, "", false);
      try {
        const email = emailEl ? emailEl.value.trim() : "";
        const res = await fetch(loginBtn.dataset.beginUrl, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ email }),
        });
        const opts = await res.json();
        if (!res.ok) throw new Error(opts.error || "Could not start passkey sign-in.");
        const challenge = opts.challenge;
        opts.challenge = b64uDecode(opts.challenge);
        if (Array.isArray(opts.allowCredentials)) {
          opts.allowCredentials = opts.allowCredentials.map((c) => ({ ...c, id: b64uDecode(c.id) }));
        }
        const assertion = await navigator.credentials.get({ publicKey: opts });
        const payload = {
          challenge,
          credential: {
            id: assertion.id,
            rawId: b64uEncode(assertion.rawId),
            type: assertion.type,
            response: {
              authenticatorData: b64uEncode(assertion.response.authenticatorData),
              clientDataJSON: b64uEncode(assertion.response.clientDataJSON),
              signature: b64uEncode(assertion.response.signature),
            },
          },
        };
        const fin = await fetch(loginBtn.dataset.completeUrl, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        });
        const out = await fin.json();
        if (!fin.ok) throw new Error(out.error || "Passkey sign-in failed.");
        window.location.href = out.redirect || "/servers";
      } catch (err) {
        setStatus(statusEl, err && err.message ? err.message : "Passkey sign-in cancelled.", true);
      }
    });
  }
})();
