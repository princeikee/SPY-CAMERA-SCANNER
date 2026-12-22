/**
 * Client for the LAN Sentinel local scanner agent.
 *
 * The browser cannot enumerate a LAN itself, so the website talks to a small
 * agent the user runs on their own machine at http://127.0.0.1:<port>.
 *
 * Two browser rules shape this file:
 *
 * 1. **Loopback is a trustworthy origin.** Chrome, Edge and Firefox allow an
 *    HTTPS page to call http://127.0.0.1 without tripping mixed-content
 *    blocking. Safari does not, which is why `probe()` reports a distinct
 *    `blocked` state rather than just "offline".
 * 2. **Private Network Access.** Chrome preflights a public->loopback request
 *    and requires `Access-Control-Allow-Private-Network: true` back. The agent
 *    sends it; nothing extra is needed here.
 */

const CANDIDATE_PORTS = [8765, 8766, 8767];
const PROBE_TIMEOUT_MS = 1500;
const REQUEST_TIMEOUT_MS = 15000;

const TOKEN_KEY = "lanSentinel.token";
const PORT_KEY = "lanSentinel.port";

export const AGENT_STATE = {
  CHECKING: "checking",
  ONLINE: "online",         // reachable, paired
  UNPAIRED: "unpaired",     // reachable, needs the pairing code
  OFFLINE: "offline",       // not running
  BLOCKED: "blocked",       // browser refuses loopback from this page
};

/** localStorage can throw in private modes; never let that break the page. */
function readStored(key) {
  try {
    return window.localStorage.getItem(key);
  } catch {
    return null;
  }
}

function writeStored(key, value) {
  try {
    if (value === null) window.localStorage.removeItem(key);
    else window.localStorage.setItem(key, value);
  } catch {
    /* ignore */
  }
}

export function getToken() {
  return readStored(TOKEN_KEY);
}

export function setToken(token) {
  writeStored(TOKEN_KEY, token);
}

export function clearToken() {
  writeStored(TOKEN_KEY, null);
}

function agentUrl(port, path) {
  return `http://127.0.0.1:${port}${path}`;
}

async function request(port, path, { method = "GET", body, token, timeout = REQUEST_TIMEOUT_MS } = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeout);

  const headers = {};
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (token) headers.Authorization = `Bearer ${token}`;

  try {
    const response = await fetch(agentUrl(port, path), {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: controller.signal,
      mode: "cors",
      cache: "no-store",
      // The agent authenticates with a bearer token, not cookies.
      credentials: "omit",
    });

    let payload = null;
    try {
      payload = await response.json();
    } catch {
      payload = null;
    }

    if (!response.ok) {
      const detail = payload?.detail;
      const message =
        typeof detail === "string"
          ? detail
          : detail?.message || `Scanner returned ${response.status}`;
      const error = new Error(message);
      error.status = response.status;
      error.payload = payload;
      throw error;
    }
    return payload;
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Look for a running agent across the candidate ports.
 *
 * A previously working port is tried first so the common case is one request.
 */
export async function probe() {
  const remembered = Number(readStored(PORT_KEY));
  const ports = Number.isFinite(remembered) && remembered > 0
    ? [remembered, ...CANDIDATE_PORTS.filter((p) => p !== remembered)]
    : CANDIDATE_PORTS;

  const token = getToken();
  let sawNetworkError = false;

  for (const port of ports) {
    try {
      const status = await request(port, "/agent/status", {
        token,
        timeout: PROBE_TIMEOUT_MS,
      });
      writeStored(PORT_KEY, String(port));
      return {
        state: status.paired ? AGENT_STATE.ONLINE : AGENT_STATE.UNPAIRED,
        port,
        status,
      };
    } catch (err) {
      // AbortError = nothing listening (or very slow). TypeError = the fetch
      // never completed: connection refused, or the browser blocked it.
      if (err.name === "TypeError") sawNetworkError = true;
      // A 401 means the agent IS there, our token is just stale.
      if (err.status === 401) {
        clearToken();
        writeStored(PORT_KEY, String(port));
        return { state: AGENT_STATE.UNPAIRED, port, status: null };
      }
    }
  }

  // Safari blocks HTTPS -> http://127.0.0.1 outright. We cannot distinguish
  // that from "not running" by status code, so use the browser as the hint.
  const isSafari =
    typeof navigator !== "undefined" &&
    /^((?!chrome|android|crios|fxios).)*safari/i.test(navigator.userAgent);

  if (sawNetworkError && isSafari && window.location.protocol === "https:") {
    return { state: AGENT_STATE.BLOCKED, port: null, status: null };
  }
  return { state: AGENT_STATE.OFFLINE, port: null, status: null };
}

/** Exchange the pairing code shown in the agent terminal for a token. */
export async function pair(port, code) {
  const result = await request(port, "/agent/pair", {
    method: "POST",
    body: { code: (code || "").trim().toUpperCase() },
  });
  setToken(result.token);
  return result;
}

export async function getStatus(port) {
  return request(port, "/agent/status", { token: getToken() });
}

export async function startScan(port, { subnet, iface } = {}) {
  return request(port, "/agent/scans", {
    method: "POST",
    token: getToken(),
    body: { subnet: subnet || "auto", interface: iface || "auto" },
  });
}

export async function getScan(port, scanId) {
  return request(port, `/agent/scans/${scanId}`, { token: getToken() });
}

export async function cancelScan(port, scanId) {
  return request(port, `/agent/scans/${scanId}/cancel`, {
    method: "POST",
    token: getToken(),
  });
}

const REPO_URL = "https://github.com/princeikee/SPY-CAMERA-SCANNER";

export const DOWNLOAD = {
  repo: REPO_URL,
  // Rebuilt and re-uploaded by .github/workflows/build-agent.yml on every
  // backend change; the tag is fixed so this URL never changes.
  windowsExe: `${REPO_URL}/releases/download/scanner-latest/LANSentinelScanner.exe`,
  windowsExeName: "LANSentinelScanner.exe",
  command: "python backend/agent.py",
};

/** The packaged scanner is Windows-only; other systems run it from source. */
export function isWindows() {
  if (typeof navigator === "undefined") return false;
  const platform = navigator.userAgentData?.platform || navigator.platform || "";
  return /win/i.test(platform) || /Windows/i.test(navigator.userAgent || "");
}
