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
  if (!el) return false;
  const style = window.getComputedStyle(el);
  return (
    style.display !== "none" &&
    style.visibility !== "hidden" &&
    el.offsetWidth > 0 &&
    el.offsetHeight > 0
  );
}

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

  const pwInput = passwordInputs[0];
  setNativeInputValue(pwInput, msg.password || "");

  if (msg.username) {
    const form = pwInput.form || document;
    const userCandidates = Array.from(
      form.querySelectorAll(
        'input[type="email"], input[type="text"], input[name*="user" i], input[name*="login" i], input[name*="email" i], input[autocomplete="username"]'
      )
    ).filter(isVisible);

    // Pick the nearest visible text/email input before the password field.
    let targetUser = null;
    for (const candidate of userCandidates) {
      if (
        candidate.compareDocumentPosition(pwInput) &
        Node.DOCUMENT_POSITION_FOLLOWING
      ) {
        targetUser = candidate;
      }
    }
    if (!targetUser && userCandidates.length > 0) {
      targetUser = userCandidates[0];
    }
    if (targetUser) {
      setNativeInputValue(targetUser, msg.username);
    }
  }

  sendResponse({ ok: true });
  return false;
});
