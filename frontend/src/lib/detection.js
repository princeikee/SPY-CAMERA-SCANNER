/**
 * Shared vocabulary for presenting detection results.
 *
 * Camera confidence and security risk are two independent axes and are
 * deliberately given two different colour ramps so they can never be read as
 * the same number:
 *
 *   camera confidence -> scan blue   ("is this a camera?")
 *   security risk     -> red/amber   ("is this device exposed?")
 */

export const CAMERA_TYPES = ["IP Camera", "DVR/NVR"];

export function isCamera(device) {
  return CAMERA_TYPES.includes(device?.device_type);
}

/** Bucket a 0-100 camera confidence into a label and colour. */
export function cameraConfidenceLevel(confidence = 0) {
  if (confidence >= 85) return { label: "CONFIRMED", text: "text-danger", bar: "bg-danger" };
  if (confidence >= 60) return { label: "LIKELY", text: "text-[#FF9500]", bar: "bg-[#FF9500]" };
  if (confidence >= 30) return { label: "POSSIBLE", text: "text-warning", bar: "bg-warning" };
  if (confidence > 0) return { label: "UNLIKELY", text: "text-[#8A8A8E]", bar: "bg-[#8A8A8E]" };
  return { label: "NO", text: "text-[#636366]", bar: "bg-[#48484A]" };
}

/**
 * Style for a security risk level. Prefers the backend's own `risk_level`
 * and falls back to the numeric score for older responses.
 */
export function riskLevelStyle(level, score = 0) {
  const resolved = level || scoreToLevel(score);
  switch (resolved) {
    case "critical":
      return { label: "CRITICAL", text: "text-danger", bar: "bg-danger", chip: "bg-danger/20 border-danger/50 text-danger" };
    case "high":
      return { label: "HIGH", text: "text-[#FF9500]", bar: "bg-[#FF9500]", chip: "bg-[#FF9500]/20 border-[#FF9500]/50 text-[#FF9500]" };
    case "medium":
      return { label: "MEDIUM", text: "text-warning", bar: "bg-warning", chip: "bg-warning/20 border-warning/50 text-warning" };
    case "low":
      return { label: "LOW", text: "text-safe", bar: "bg-safe", chip: "bg-safe/20 border-safe/50 text-safe" };
    default:
      return { label: "NONE", text: "text-[#636366]", bar: "bg-[#48484A]", chip: "bg-white/5 border-white/10 text-[#8A8A8E]" };
  }
}

function scoreToLevel(score) {
  if (score >= 70) return "critical";
  if (score >= 45) return "high";
  if (score >= 20) return "medium";
  if (score > 0) return "low";
  return "none";
}

/** Badge styling per device type. Only cameras get an alarming colour. */
export function deviceTypeStyle(type) {
  if (type === "IP Camera" || type === "DVR/NVR") {
    return "bg-danger/20 border border-danger/50 text-danger";
  }
  if (type === "Unknown") {
    return "bg-white/5 border border-white/10 text-[#8A8A8E]";
  }
  return "bg-scan/10 border border-scan/30 text-scan";
}

/** Human label for an evidence source, used to group the evidence list. */
export const SOURCE_LABELS = {
  onvif: "ONVIF",
  rtsp: "RTSP",
  http: "HTTP",
  ssdp: "SSDP",
  mdns: "mDNS",
  oui: "MAC vendor",
  tcp: "Open ports",
  hostname: "Hostname",
  arp: "ARP",
  icmp: "Network",
  nmap: "nmap",
  udp: "UDP",
};

/**
 * Evidence that supports a camera verdict (weight > 0), strongest first.
 * Zero-weight entries are device-type hints, not camera evidence, so they
 * are surfaced separately.
 */
export function cameraEvidence(device) {
  return (device?.evidence || [])
    .filter((item) => item.weight > 0)
    .sort((a, b) => b.weight - a.weight);
}

export function typeHints(device) {
  return (device?.evidence || []).filter((item) => item.weight === 0);
}

/** Protocols confirmed present on a device, for a compact chip row. */
export function activeProtocols(device) {
  const protocols = device?.protocols || {};
  const order = ["onvif", "rtsp", "http", "ssdp", "mdns", "arp", "nmap"];
  return order.filter((key) => protocols[key]).map((key) => SOURCE_LABELS[key] || key);
}

export function formatDate(value) {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "—";
  return date.toLocaleDateString(undefined, { month: "short", day: "numeric", year: "numeric" });
}

export function formatDateTime(value) {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "—";
  return date.toLocaleString();
}
