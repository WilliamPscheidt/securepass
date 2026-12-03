(() => {
  if (window.__gopasswordInjected) return;
  window.__gopasswordInjected = true;

  const ATTACHED_ATTR = "data-gp-attached";
  let activeDropdown = null;

  function setNativeInputValue(input, value) {
    const proto = Object.getPrototypeOf(input);
    const descriptor = Object.getOwnPropertyDescriptor(proto, "value");
    if (descriptor && descriptor.set) {
      descriptor.set.call(input, value);
    } else {
      input.value = value;
    }
    input.dispatchEvent(new Event("input", { bubbles: true }));
    input.dispatchEvent(new Event("change", { bubbles: true }));
  }

  function isVisible(el) {
    if (!el || !el.isConnected) return false;
    const style = window.getComputedStyle(el);
    return (
      style.display !== "none" &&
      style.visibility !== "hidden" &&
      el.offsetWidth > 0 &&
      el.offsetHeight > 0
    );
  }

  function findUsernameInput(pwInput) {
    const form = pwInput.form || document;
    const candidates = Array.from(
      form.querySelectorAll(
        'input[type="email"], input[type="text"], input[name*="user" i], input[name*="login" i], input[name*="email" i], input[autocomplete="username"]'
      )
    ).filter(isVisible);

    let target = null;
    for (const c of candidates) {
      if (c.compareDocumentPosition(pwInput) & Node.DOCUMENT_POSITION_FOLLOWING) {
        target = c;
      }
    }
    return target || candidates[0] || null;
  }

  function fillCredentials(pwInput, username, password) {
    setNativeInputValue(pwInput, password || "");
    if (username) {
      const userInput = findUsernameInput(pwInput);
      if (userInput) {
        setNativeInputValue(userInput, username);
      }
    }
  }

  function nativeCall(payload) {
    return new Promise((resolve) => {
      try {
        chrome.runtime.sendMessage({ target: "native", payload }, (resp) => {
          if (chrome.runtime.lastError) {
            resolve({ ok: false, error: chrome.runtime.lastError.message });
            return;
          }
          resolve(resp || { ok: false, error: "Sem resposta do host nativo." });
        });
      } catch (err) {
        resolve({ ok: false, error: err.message || String(err) });
      }
    });
  }

  function closeDropdown() {
    if (activeDropdown) {
      activeDropdown.remove();
      activeDropdown = null;
    }
  }

  function openDropdown(pwInput, anchorBtn) {
    closeDropdown();

    const host = document.createElement("div");
    host.style.position = "fixed";
    host.style.zIndex = "2147483647";
    const rect = pwInput.getBoundingClientRect();
    const top = Math.min(window.innerHeight - 260, rect.bottom + 6);
    const left = Math.max(8, Math.min(window.innerWidth - 310, rect.left));
    host.style.top = `${Math.max(8, top)}px`;
    host.style.left = `${left}px`;

    // Closed Shadow DOM isolates master password input & credentials UI from page scripts.
    const shadow = host.attachShadow({ mode: "closed" });
    const style = document.createElement("style");
    style.textContent = `
      .gp-box {
        width: 296px;
        background: #0f172a;
        color: #f1f5f9;
        border: 1px solid #334155;
        border-radius: 10px;
        box-shadow: 0 12px 30px rgba(0,0,0,0.45);
        font-family: "Segoe UI", system-ui, sans-serif;
        font-size: 12px;
        overflow: hidden;
      }
      .gp-head {
        display: flex;
        align-items: center;
        justify-content: space-between;
        padding: 9px 12px;
        background: #1e293b;
        border-bottom: 1px solid #334155;
        font-weight: 700;
      }
      .gp-close {
        background: none;
        border: none;
        color: #94a3b8;
        cursor: pointer;
        font-size: 14px;
      }
      .gp-body {
        padding: 10px;
        max-height: 240px;
        overflow-y: auto;
      }
      .gp-err {
        color: #fecaca;
        background: rgba(239,68,68,0.18);
        border: 1px solid #ef4444;
        border-radius: 6px;
        padding: 6px 8px;
        margin-bottom: 8px;
      }
      .gp-input {
        width: 100%;
        box-sizing: border-box;
        padding: 7px 9px;
        border-radius: 6px;
        border: 1px solid #334155;
        background: #1e293b;
        color: #f1f5f9;
        margin-bottom: 8px;
        outline: none;
      }
      .gp-input:focus {
        border-color: #10b981;
      }
      .gp-btn {
        width: 100%;
        padding: 7px 10px;
        border: none;
        border-radius: 6px;
        background: #10b981;
        color: #052e16;
        font-weight: 700;
        cursor: pointer;
      }
      .gp-item {
        display: flex;
        flex-direction: column;
        padding: 7px 9px;
        border-radius: 6px;
        border: 1px solid #334155;
        background: #1e293b;
        margin-bottom: 6px;
        cursor: pointer;
        text-align: left;
        width: 100%;
        color: #f1f5f9;
      }
      .gp-item:hover {
        border-color: #10b981;
      }
      .gp-item.matched {
        border-color: #10b981;
      }
      .gp-title {
        font-weight: 600;
        font-size: 12px;
      }
      .gp-user {
        color: #94a3b8;
        font-size: 11px;
      }
      .gp-empty {
        color: #94a3b8;
        text-align: center;
        padding: 8px 0;
      }
    `;

    const box = document.createElement("div");
    box.className = "gp-box";

    const head = document.createElement("div");
    head.className = "gp-head";
    const title = document.createElement("span");
    title.textContent = "GoPassword";
    const closeBtn = document.createElement("button");
    closeBtn.className = "gp-close";
    closeBtn.textContent = "✕";
    closeBtn.onclick = closeDropdown;
    head.append(title, closeBtn);

    const body = document.createElement("div");
    body.className = "gp-body";
    body.textContent = "Carregando...";

    box.append(head, body);
    shadow.append(style, box);

    // Prevent page keyloggers/listeners from seeing keystrokes inside closed Shadow DOM.
    for (const evt of ["keydown", "keyup", "keypress", "input"]) {
      shadow.addEventListener(evt, (e) => e.stopPropagation());
    }

    document.documentElement.appendChild(host);
    activeDropdown = host;

    const domain = window.location.hostname.toLowerCase();

    async function renderList() {
      const res = await nativeCall({ action: "list", domain });
      body.innerHTML = "";

      if (!res.ok) {
        if (!res.unlocked) {
          renderUnlock(res.error && res.error !== "cofre bloqueado" ? res.error : "");
        } else {
          const errDiv = document.createElement("div");
          errDiv.className = "gp-err";
          errDiv.textContent = res.error || "Erro ao consultar cofre.";
          body.appendChild(errDiv);
        }
        return;
      }

      const entries = (res.entries || []).sort(
        (a, b) => Number(b.matched) - Number(a.matched)
      );
      const matched = entries.filter((e) => e.matched);
      const toShow = matched.length > 0 ? matched : entries.slice(0, 8);

      if (toShow.length === 0) {
        const empty = document.createElement("div");
        empty.className = "gp-empty";
        empty.textContent = "Nenhuma entrada encontrada no cofre.";
        body.appendChild(empty);
        return;
      }

      for (const entry of toShow) {
        const item = document.createElement("button");
        item.type = "button";
        item.className = "gp-item" + (entry.matched ? " matched" : "");

        const t = document.createElement("span");
        t.className = "gp-title";
        t.textContent = entry.title;

        const u = document.createElement("span");
        u.className = "gp-user";
        u.textContent = entry.username || entry.url || entry.category;

        item.append(t, u);
        item.onclick = async () => {
          const secret = await nativeCall({ action: "get_secret", id: entry.id });
          if (secret.ok) {
            fillCredentials(pwInput, secret.username, secret.password);
            closeDropdown();
          } else {
            body.innerHTML = "";
            const errDiv = document.createElement("div");
            errDiv.className = "gp-err";
            errDiv.textContent = secret.error || "Falha ao obter senha.";
            body.appendChild(errDiv);
          }
        };
        body.appendChild(item);
      }
    }

    function renderUnlock(errMsg) {
      body.innerHTML = "";
      if (errMsg) {
        const errDiv = document.createElement("div");
        errDiv.className = "gp-err";
        errDiv.textContent = errMsg;
        body.appendChild(errDiv);
      }
      const pw = document.createElement("input");
      pw.type = "password";
      pw.className = "gp-input";
      pw.placeholder = "Senha mestra do cofre";
      pw.autocomplete = "off";

      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "gp-btn";
      btn.textContent = "Desbloquear e Preencher";

      const doUnlock = async () => {
        const val = pw.value;
        pw.value = "";
        if (!val) return;
        btn.disabled = true;
        btn.textContent = "Verificando...";
        const res = await nativeCall({ action: "unlock", password: val });
        if (!res.ok) {
          renderUnlock(res.error || "Senha incorreta.");
          return;
        }
        await renderList();
      };

      btn.onclick = doUnlock;
      pw.addEventListener("keydown", (e) => {
        if (e.key === "Enter") {
          e.preventDefault();
          doUnlock();
        }
      });

      body.append(pw, btn);
      setTimeout(() => pw.focus(), 10);
    }

    renderList();

    const onOutsideClick = (e) => {
      if (e.target !== host && e.target !== anchorBtn) {
        closeDropdown();
        document.removeEventListener("mousedown", onOutsideClick, true);
      }
    };
    setTimeout(() => {
      document.addEventListener("mousedown", onOutsideClick, true);
    }, 0);
  }

  function attachIcon(pwInput) {
    if (pwInput.getAttribute(ATTACHED_ATTR) === "1" || !isVisible(pwInput)) {
      return;
    }
    pwInput.setAttribute(ATTACHED_ATTR, "1");

    const btnHost = document.createElement("span");
    btnHost.style.position = "fixed";
    btnHost.style.zIndex = "2147483646";
    btnHost.style.width = "20px";
    btnHost.style.height = "20px";
    btnHost.style.pointerEvents = "auto";

    const shadow = btnHost.attachShadow({ mode: "closed" });
    const btn = document.createElement("button");
    btn.type = "button";
    btn.title = "Preencher com GoPassword";
    btn.style.cssText =
      "width:20px;height:20px;padding:0;border:none;border-radius:4px;background:#0f172a;cursor:pointer;display:flex;align-items:center;justify-content:center;box-shadow:0 1px 3px rgba(0,0,0,0.4);";
    btn.innerHTML =
      '<svg width="14" height="14" viewBox="0 0 24 24" fill="none"><rect x="4" y="10" width="16" height="11" rx="2.5" fill="#10b981"/><path d="M8 10V7a4 4 0 118 0v3" stroke="#34d399" stroke-width="2.2" stroke-linecap="round"/><circle cx="12" cy="15.5" r="1.5" fill="#0f172a"/></svg>';

    btn.onclick = (e) => {
      e.preventDefault();
      e.stopPropagation();
      openDropdown(pwInput, btnHost);
    };

    shadow.appendChild(btn);
    document.documentElement.appendChild(btnHost);

    const reposition = () => {
      if (!pwInput.isConnected || !isVisible(pwInput)) {
        btnHost.style.display = "none";
        return;
      }
      const r = pwInput.getBoundingClientRect();
      btnHost.style.display = "block";
      btnHost.style.top = `${r.top + (r.height - 20) / 2}px`;
      btnHost.style.left = `${r.right - 26}px`;
    };

    reposition();
    window.addEventListener("scroll", reposition, true);
    window.addEventListener("resize", reposition);
    const ro = new ResizeObserver(reposition);
    ro.observe(pwInput);
  }

  function scanPasswordFields() {
    const fields = document.querySelectorAll('input[type="password"]');
    for (const f of fields) {
      attachIcon(f);
    }
  }

  scanPasswordFields();
  const mo = new MutationObserver(scanPasswordFields);
  mo.observe(document.documentElement, { childList: true, subtree: true });

  chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
    if (!msg || msg.action !== "autofill") {
      return false;
    }
    const passwordInputs = Array.from(
      document.querySelectorAll('input[type="password"]')
    ).filter(isVisible);

    if (passwordInputs.length === 0) {
      sendResponse({ ok: false, error: "Nenhum campo de senha visível nesta página." });
      return false;
    }
    fillCredentials(passwordInputs[0], msg.username, msg.password);
    sendResponse({ ok: true });
    return false;
  });
})();
