// Thin client for the BLVA FastAPI backend (Layer 2).
// Base URL comes from VITE_API_BASE (see .env.example); falls back to localhost:8000.
const BASE = (import.meta.env.VITE_API_BASE || "http://127.0.0.1:8000").replace(/\/$/, "");

export const API_BASE = BASE;

async function request(path, options = {}) {
  let res;
  try {
    res = await fetch(`${BASE}${path}`, {
      headers: { "Content-Type": "application/json" },
      ...options,
    });
  } catch (e) {
    throw new Error(
      `Could not reach the API at ${BASE}. Is the backend running? (python run_api.py)`
    );
  }
  if (!res.ok) {
    let detail = `${res.status} ${res.statusText}`;
    try {
      const body = await res.json();
      if (body && body.detail) detail = typeof body.detail === "string" ? body.detail : JSON.stringify(body.detail);
    } catch (_) {
      /* ignore */
    }
    throw new Error(detail);
  }
  if (res.status === 204) return null;
  return res.json();
}

export const getHealth = () => request("/health");
export const getRules = () => request("/rules");
export const getConfig = () => request("/config");
export const getTestCases = () => request("/test-cases");

// Last stored assessment result (404 if none has been run yet).
export const getFindings = () => request("/findings");

// Run an assessment. body: { url, db_url?, only?, allow_external?, config? }
export const runAssess = (body) =>
  request("/assess", { method: "POST", body: JSON.stringify(body) });
