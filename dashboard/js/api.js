/** API fetch wrapper with automatic CSRF header injection and 401/409 handling. */

let csrfToken = sessionStorage.getItem("ogk_csrf") || "";

export function setCsrfToken(tok) {
  csrfToken = tok || "";
  if (csrfToken) sessionStorage.setItem("ogk_csrf", csrfToken);
  else sessionStorage.removeItem("ogk_csrf");
}

export function getCsrfToken() {
  return csrfToken;
}

export async function apiFetch(path, opts = {}) {
  const method = (opts.method || "GET").toUpperCase();
  const headers = Object.assign({ "Content-Type": "application/json" }, opts.headers || {});
  if (["POST", "PUT", "PATCH", "DELETE"].includes(method) && csrfToken) {
    headers["X-CSRF-Token"] = csrfToken;
  }
  const resp = await fetch(path, {
    credentials: "same-origin",
    ...opts,
    method,
    headers,
  });
  const text = await resp.text();
  let data = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = { detail: text };
  }
  if (!resp.ok) {
    const err = new Error((data && data.detail) || `HTTP ${resp.status}`);
    err.status = resp.status;
    err.data = data;
    throw err;
  }
  return { data, etag: resp.headers.get("ETag") };
}
