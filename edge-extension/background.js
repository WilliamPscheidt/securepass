const HOST_NAME = "com.gopassword.vault";

let nativePort = null;
let pendingResolvers = [];

function ensurePort() {
  if (nativePort) {
    return nativePort;
  }
  nativePort = chrome.runtime.connectNative(HOST_NAME);
  nativePort.onMessage.addListener((msg) => {
    const resolver = pendingResolvers.shift();
    if (resolver) {
      resolver.resolve(msg);
    }
  });
  nativePort.onDisconnect.addListener(() => {
    const err = chrome.runtime.lastError
      ? chrome.runtime.lastError.message
      : "Conexão com o host nativo encerrada.";
    nativePort = null;
    while (pendingResolvers.length > 0) {
      const resolver = pendingResolvers.shift();
      resolver.resolve({ ok: false, error: err });
    }
  });
  return nativePort;
}

function sendToNative(payload) {
  return new Promise((resolve) => {
    try {
      const port = ensurePort();
      pendingResolvers.push({ resolve });
      port.postMessage(payload);
    } catch (e) {
      resolve({ ok: false, error: e.message || String(e) });
    }
  });
}

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (!msg || msg.target !== "native") {
    return false;
  }
  sendToNative(msg.payload).then(sendResponse);
  return true;
});
