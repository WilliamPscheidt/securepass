const unlockView = document.getElementById("unlockView");
const vaultView = document.getElementById("vaultView");
const lockBtn = document.getElementById("lockBtn");
const errorBanner = document.getElementById("errorBanner");
const infoBanner = document.getElementById("infoBanner");

const vaultPathInput = document.getElementById("vaultPathInput");
const masterPwInput = document.getElementById("masterPwInput");
const unlockBtn = document.getElementById("unlockBtn");

const searchInput = document.getElementById("searchInput");
const entryList = document.getElementById("entryList");
const activeSiteLabel = document.getElementById("activeSiteLabel");

const genToggleBtn = document.getElementById("genToggleBtn");
const genPanel = document.getElementById("genPanel");
const genOutput = document.getElementById("genOutput");
const genCopyBtn = document.getElementById("genCopyBtn");
const genRefreshBtn = document.getElementById("genRefreshBtn");
const genLenSlider = document.getElementById("genLenSlider");
const genLenVal = document.getElementById("genLenVal");

let allEntries = [];
let activeTabId = null;
let activeDomain = "";

function nativeCall(payload) {
  return chrome.runtime.sendMessage({ target: "native", payload });
}

function showError(msg) {
  errorBanner.textContent = msg;
  errorBanner.classList.remove("hidden");
  infoBanner.classList.add("hidden");
}

function showInfo(msg) {
  infoBanner.textContent = msg;
  infoBanner.classList.remove("hidden");
  errorBanner.classList.add("hidden");
}

function clearBanners() {
  errorBanner.classList.add("hidden");
  infoBanner.classList.add("hidden");
}

function extractDomain(rawUrl) {
  if (!rawUrl) return "";
  try {
    const s = rawUrl.includes("://") ? rawUrl : "https://" + rawUrl;
    const u = new URL(s);
    if (u.protocol !== "http:" && u.protocol !== "https:") return "";
    return u.hostname.toLowerCase();
  } catch {
    return "";
  }
}

async function detectActiveTab() {
  try {
    const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
    if (tabs && tabs[0]) {
      activeTabId = tabs[0].id;
      activeDomain = extractDomain(tabs[0].url || "");
    }
  } catch {
    activeDomain = "";
  }
}

async function init() {
  await detectActiveTab();
  const res = await nativeCall({ action: "status" });
  if (!res || !res.ok) {
    unlockView.classList.remove("hidden");
    vaultView.classList.add("hidden");
    lockBtn.classList.add("hidden");
    showError(
      (res && res.error) ||
        "Host nativo não encontrado. Execute edge-extension/native-host/install-host.ps1."
    );
    return;
  }

  if (res.vault_path) {
    vaultPathInput.value = res.vault_path;
  }

  if (res.unlocked) {
    await loadVaultEntries();
  } else {
    showUnlockView();
  }
}

function showUnlockView() {
  unlockView.classList.remove("hidden");
  vaultView.classList.add("hidden");
  lockBtn.classList.add("hidden");
  masterPwInput.focus();
}

async function loadVaultEntries() {
  clearBanners();
  const res = await nativeCall({ action: "list", domain: activeDomain });
  if (!res || !res.ok) {
    showUnlockView();
    if (res && res.error) showError(res.error);
    return;
  }

  unlockView.classList.add("hidden");
  vaultView.classList.remove("hidden");
  lockBtn.classList.remove("hidden");

  allEntries = (res.entries || []).sort((a, b) => Number(b.matched) - Number(a.matched));
  activeSiteLabel.textContent = activeDomain
    ? `Site atual: ${activeDomain}`
    : "Nenhuma aba HTTP/HTTPS ativa";
  renderEntries();
}

function renderEntries() {
  const q = searchInput.value.trim().toLowerCase();
  const filtered = allEntries.filter((e) => {
    if (!q) return true;
    return (
      (e.title && e.title.toLowerCase().includes(q)) ||
      (e.username && e.username.toLowerCase().includes(q)) ||
      (e.url && e.url.toLowerCase().includes(q))
    );
  });

  entryList.innerHTML = "";
  if (filtered.length === 0) {
    const empty = document.createElement("li");
    empty.className = "hint";
    empty.textContent = "Nenhuma entrada encontrada.";
    entryList.appendChild(empty);
    return;
  }

  for (const e of filtered) {
    const li = document.createElement("li");
    li.className = "entry-item" + (e.matched ? " matched" : "");

    const left = document.createElement("div");
    left.className = "entry-left";

    const img = document.createElement("img");
    img.className = "site-icon";
    const domain = extractDomain(e.url);
    img.src = domain
      ? `https://www.google.com/s2/favicons?domain=${encodeURIComponent(domain)}&sz=32`
      : "icons/icon48.png";
    img.onerror = () => {
      img.src = "icons/icon48.png";
    };

    const meta = document.createElement("div");
    meta.className = "entry-meta";
    const titleDiv = document.createElement("div");
    titleDiv.className = "entry-title";
    titleDiv.textContent = e.title;
    const userDiv = document.createElement("div");
    userDiv.className = "entry-user";
    userDiv.textContent = e.username || e.category;
    meta.append(titleDiv, userDiv);

    left.append(img, meta);

    const actions = document.createElement("div");
    actions.className = "entry-actions";

    const fillBtn = document.createElement("button");
    fillBtn.className = "btn btn-primary";
    fillBtn.textContent = "Preencher";
    fillBtn.onclick = () => autofillEntry(e.id);

    const copyBtn = document.createElement("button");
    copyBtn.className = "btn";
    copyBtn.textContent = "Copiar";
    copyBtn.onclick = () => copyEntryPassword(e.id);

    actions.append(fillBtn, copyBtn);
    li.append(left, actions);
    entryList.appendChild(li);
  }
}

async function autofillEntry(id) {
  clearBanners();
  const res = await nativeCall({ action: "get_secret", id });
  if (!res || !res.ok) {
    showError((res && res.error) || "Erro ao obter credencial.");
    return;
  }
  if (!activeTabId) {
    showError("Nenhuma aba ativa para preencher.");
    return;
  }
  chrome.tabs.sendMessage(
    activeTabId,
    { action: "autofill", username: res.username, password: res.password },
    (resp) => {
      if (chrome.runtime.lastError || !resp || !resp.ok) {
        showError(
          (resp && resp.error) ||
            "Não foi possível preencher nesta página."
        );
      } else {
        showInfo("Credenciais preenchidas na página.");
      }
    }
  );
}

async function copyEntryPassword(id) {
  clearBanners();
  const res = await nativeCall({ action: "get_secret", id });
  if (!res || !res.ok) {
    showError((res && res.error) || "Erro ao obter senha.");
    return;
  }
  await navigator.clipboard.writeText(res.password);
  showInfo("Senha copiada para a área de transferência.");
}

async function generatePassword() {
  const len = Number(genLenSlider.value) || 20;
  const res = await nativeCall({
    action: "generate_password",
    length: len,
    use_lower: true,
    use_upper: true,
    use_digits: true,
    use_symbols: true,
    exclude_ambiguous: false,
  });
  if (res && res.ok) {
    genOutput.value = res.generated;
  }
}

unlockBtn.onclick = async () => {
  clearBanners();
  const vp = vaultPathInput.value.trim();
  const pw = masterPwInput.value;
  masterPwInput.value = "";
  if (!pw) {
    showError("Informe a senha mestra.");
    return;
  }
  unlockBtn.disabled = true;
  const res = await nativeCall({ action: "unlock", vault_path: vp, password: pw });
  unlockBtn.disabled = false;
  if (!res || !res.ok) {
    showError((res && res.error) || "Falha ao desbloquear.");
    return;
  }
  await loadVaultEntries();
};

masterPwInput.addEventListener("keydown", (e) => {
  if (e.key === "Enter") unlockBtn.click();
});

lockBtn.onclick = async () => {
  await nativeCall({ action: "lock" });
  allEntries = [];
  showUnlockView();
  showInfo("Cofre bloqueado.");
};

searchInput.oninput = renderEntries;

genToggleBtn.onclick = () => {
  genPanel.classList.toggle("hidden");
  if (!genPanel.classList.contains("hidden") && !genOutput.value) {
    generatePassword();
  }
};

genRefreshBtn.onclick = generatePassword;
genLenSlider.oninput = () => {
  genLenVal.textContent = genLenSlider.value;
  generatePassword();
};
genCopyBtn.onclick = async () => {
  if (genOutput.value) {
    await navigator.clipboard.writeText(genOutput.value);
    showInfo("Senha gerada copiada.");
  }
};

init();
