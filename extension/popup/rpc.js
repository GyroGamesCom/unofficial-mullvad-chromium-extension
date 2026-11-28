/**
 * Request/response messaging with the service worker (see background/router.js).
 */

export function send(type, extra = {}) {
  return new Promise((resolve, reject) => {
    chrome.runtime.sendMessage({ type, ...extra }, (response) => {
      const runtimeError = chrome.runtime.lastError;
      if (runtimeError) {
        reject(new Error(runtimeError.message));
        return;
      }
      if (!response) {
        reject(new Error("The extension background did not answer."));
        return;
      }
      if (!response.ok) {
        const error = new Error(
          (response.error && response.error.message) || "Request failed."
        );
        error.code = response.error && response.error.code;
        reject(error);
        return;
      }
      resolve(response);
    });
  });
}
