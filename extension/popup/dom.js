/**
 * Small DOM helpers: element lookup, error banners and the transient notice.
 */

export const $ = (id) => document.getElementById(id);

let noticeTimer = null;

export function showError(message, target = "globalError") {
  const node = $(target);
  if (!message) {
    node.hidden = true;
    node.textContent = "";
    return;
  }
  node.hidden = false;
  node.textContent = message;
}

export function showNotice(message) {
  const node = $("notice");
  node.textContent = message;
  node.hidden = false;
  if (noticeTimer) clearTimeout(noticeTimer);
  noticeTimer = setTimeout(() => {
    node.hidden = true;
    node.textContent = "";
    noticeTimer = null;
  }, 3500);
}
