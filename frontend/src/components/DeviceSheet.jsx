import {
  Sheet, SheetContent, SheetHeader, SheetTitle, SheetDescription,
} from "@/components/ui/sheet";
import { Badge } from "@/components/ui/badge";
import {
  Warning, ShieldCheck, VideoCamera, CheckCircle, Info, Clock,
} from "@phosphor-icons/react";
import {
  activeProtocols, cameraConfidenceLevel, cameraEvidence, deviceTypeStyle,
  formatDate, formatDateTime, riskLevelStyle, SOURCE_LABELS, typeHints,
} from "@/lib/detection";

function SectionHeading({ children }) {
  return (
    <h4 className="mb-3 font-mono text-xs uppercase tracking-[0.2em] text-[#8A8A8E]">
      {children}
    </h4>
  );
}

/**
 * The two scores, presented as visually distinct panels so "how likely is
 * this a camera" is never confused with "how exposed is this device".
 */
function ScorePanels({ device }) {
  const confidence = device.camera_confidence ?? 0;
  const cameraLevel = cameraConfidenceLevel(confidence);
  const risk = riskLevelStyle(device.risk_level, device.risk_score);

  return (
    <div className="mt-6 grid grid-cols-1 gap-3 sm:grid-cols-2">
      {/* Camera identification */}
      <div data-testid="camera-confidence" className="rounded-lg border border-white/10 bg-app p-4">
        <div className="mb-2 flex items-center gap-2">
          <VideoCamera size={14} weight="duotone" className="text-scan" />
          <span className="font-mono text-[10px] uppercase tracking-[0.18em] text-[#8A8A8E]">
            Camera Confidence
          </span>
        </div>
        <div className={`font-heading text-4xl font-black ${cameraLevel.text}`}>
          {confidence}%
        </div>
        <div className="mt-3 h-2 w-full overflow-hidden rounded-full bg-white/5">
          <div
            className={`h-full rounded-full transition-all duration-500 ${cameraLevel.bar}`}
            style={{ width: `${confidence}%` }}
          />
        </div>
        <div className="mt-2 font-mono text-[11px] capitalize text-[#8A8A8E]">
          {device.camera_verdict || cameraLevel.label.toLowerCase()}
        </div>
      </div>

      {/* Security assessment - independent of the above */}
      <div data-testid="device-risk-score" className="rounded-lg border border-white/10 bg-app p-4">
        <div className="mb-2 flex items-center gap-2">
          <ShieldCheck size={14} weight="duotone" className="text-warning" />
          <span className="font-mono text-[10px] uppercase tracking-[0.18em] text-[#8A8A8E]">
            Security Risk
          </span>
        </div>
        <div className={`font-heading text-4xl font-black ${risk.text}`}>
          {risk.label}
        </div>
        <div className="mt-3 h-2 w-full overflow-hidden rounded-full bg-white/5">
          <div
            className={`h-full rounded-full transition-all duration-500 ${risk.bar}`}
            style={{ width: `${device.risk_score ?? 0}%` }}
          />
        </div>
        <div className="mt-2 font-mono text-[11px] text-[#8A8A8E]">
          score {device.risk_score ?? 0}/100
        </div>
      </div>
    </div>
  );
}

/** Why the scanner reached its camera verdict. */
function EvidenceList({ device }) {
  const evidence = cameraEvidence(device);
  const hints = typeHints(device);

  if (!evidence.length && !hints.length) {
    return (
      <div className="mt-6">
        <SectionHeading>Detection Evidence</SectionHeading>
        <p className="rounded-md border border-white/10 bg-app p-3 text-xs text-[#8A8A8E]">
          No camera indicators were found on this device.
        </p>
      </div>
    );
  }

  return (
    <div className="mt-6">
      <SectionHeading>Detection Evidence</SectionHeading>
      <div className="space-y-2">
        {evidence.map((item) => (
          <div
            key={item.signal}
            className="flex items-start gap-2 rounded-md border border-safe/15 bg-safe/5 p-3"
          >
            <CheckCircle size={14} weight="fill" className="mt-0.5 flex-shrink-0 text-safe" />
            <div className="min-w-0 flex-1">
              <div className="flex items-center gap-2">
                <Badge className="rounded-sm border border-white/10 bg-white/5 px-1.5 py-0 font-mono text-[10px] text-white">
                  {SOURCE_LABELS[item.source] || item.source}
                </Badge>
                <span className="font-mono text-[10px] text-[#636366]">
                  +{Math.round(item.weight * 100)}%
                </span>
              </div>
              <p className="mt-1 break-words text-xs leading-relaxed text-[#C7C7CC]">
                {item.detail}
              </p>
            </div>
          </div>
        ))}

        {/* Zero-weight signals are device-type hints, not camera evidence. */}
        {hints.map((item) => (
          <div
            key={item.signal}
            className="flex items-start gap-2 rounded-md border border-white/10 bg-app p-3"
          >
            <Info size={14} weight="fill" className="mt-0.5 flex-shrink-0 text-[#8A8A8E]" />
            <p className="min-w-0 break-words text-xs leading-relaxed text-[#8A8A8E]">
              {item.detail}
            </p>
          </div>
        ))}
      </div>
    </div>
  );
}

function RiskFindings({ device }) {
  const findings = device.risk_findings || [];
  if (!findings.length) {
    // Fall back to the legacy string list if an older scan is being viewed.
    const legacy = device.risk_factors || [];
    if (!legacy.length) return null;
    return (
      <div className="mt-6">
        <SectionHeading>Security Findings</SectionHeading>
        <div className="space-y-2">
          {legacy.map((factor, i) => (
            <div key={i} className="rounded-md border border-danger/10 bg-danger/5 p-3 font-mono text-xs text-[#8A8A8E]">
              {factor}
            </div>
          ))}
        </div>
      </div>
    );
  }

  return (
    <div className="mt-6">
      <SectionHeading>Security Findings</SectionHeading>
      <div className="space-y-2">
        {findings.map((finding) => {
          const style = riskLevelStyle(finding.severity, finding.score);
          return (
            <div
              key={`${finding.code}-${finding.port ?? "x"}`}
              className="flex items-start gap-2 rounded-md border border-danger/10 bg-danger/5 p-3"
            >
              <Warning size={14} weight="fill" className={`mt-0.5 flex-shrink-0 ${style.text}`} />
              <div className="min-w-0 flex-1">
                <div className="flex items-center gap-2">
                  <Badge className={`rounded-sm border px-1.5 py-0 font-mono text-[10px] ${style.chip}`}>
                    {style.label}
                  </Badge>
                  {finding.port != null && (
                    <span className="font-mono text-[10px] text-[#636366]">port {finding.port}</span>
                  )}
                </div>
                <p className="mt-1 break-words text-xs leading-relaxed text-[#C7C7CC]">
                  {finding.detail}
                </p>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}

function ServiceList({ device }) {
  const services = device.services || [];
  if (!services.length) return null;

  return (
    <div className="mt-6">
      <SectionHeading>Services ({services.length})</SectionHeading>
      <div className="space-y-2">
        {services.map((service) => (
          <div key={`${service.port}-${service.service}`} className="rounded-md border border-white/10 bg-app p-3">
            <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
              <div className="flex min-w-0 items-center gap-2">
                <Badge className="rounded-sm border border-white/10 bg-white/5 px-1.5 py-0 font-mono text-[10px] text-white">
                  {service.port}/{service.protocol || "tcp"}
                </Badge>
                <span className="min-w-0 truncate text-sm font-medium text-white">
                  {service.service}
                </span>
                {service.requires_auth === false && (
                  <Badge className="rounded-sm border border-danger/40 bg-danger/20 px-1.5 py-0 font-mono text-[9px] text-danger">
                    NO AUTH
                  </Badge>
                )}
              </div>
              {service.product && (
                <span className="break-all font-mono text-xs text-[#8A8A8E]">{service.product}</span>
              )}
            </div>
            {service.auth_realm && (
              <div className="mt-2 break-words font-mono text-[11px] text-[#8A8A8E]">
                realm: {service.auth_realm}
              </div>
            )}
            {service.notes?.length > 0 && (
              <div className="mt-2 space-y-1">
                {service.notes.map((note) => (
                  <div key={note} className="break-words font-mono text-[11px] text-[#636366]">
                    {note}
                  </div>
                ))}
              </div>
            )}
          </div>
        ))}
      </div>
    </div>
  );
}

export default function DeviceSheet({ device, open, onClose }) {
  if (!device) return null;

  const protocols = activeProtocols(device);
  const identityRows = [
    { label: "IP Address", value: device.ip, mono: true },
    { label: "MAC Address", value: device.mac, mono: true },
    { label: "Vendor", value: device.vendor },
    { label: "Model", value: device.model || device.friendly_name || "Unknown" },
    { label: "Hostname", value: device.hostname || "—" },
    { label: "Discovered via", value: (device.discovery_sources || []).join(", ") || "—" },
  ];

  return (
    <Sheet open={open} onOpenChange={onClose}>
      <SheetContent
        side="right"
        className="max-h-dvh w-full overflow-y-auto border-l border-white/10 bg-surface p-0 sm:max-w-md"
      >
        <div className="p-4 pb-[calc(1rem+env(safe-area-inset-bottom))] sm:p-6">
          <SheetHeader>
            <div className="mb-1 flex items-center gap-3">
              <VideoCamera
                size={24}
                weight="duotone"
                className={device.camera_confidence >= 60 ? "text-danger" : "text-[#8A8A8E]"}
              />
              <SheetTitle className="font-heading text-lg font-bold text-white">
                {device.device_type}
              </SheetTitle>
            </div>
            <SheetDescription className="font-mono text-sm text-[#8A8A8E]">
              {device.ip}
              {device.vendor && device.vendor !== "Unknown" ? ` · ${device.vendor}` : ""}
            </SheetDescription>
          </SheetHeader>

          <div className="mt-4">
            <Badge className={`rounded-sm px-2 py-0.5 font-mono text-[11px] ${deviceTypeStyle(device.device_type)}`}>
              {device.device_type}
            </Badge>
          </div>

          <ScorePanels device={device} />

          {protocols.length > 0 && (
            <div className="mt-6">
              <SectionHeading>Protocols</SectionHeading>
              <div className="flex flex-wrap gap-2">
                {protocols.map((name) => (
                  <Badge
                    key={name}
                    className="rounded-sm border border-scan/30 bg-scan/10 px-2 py-0.5 font-mono text-[11px] text-scan"
                  >
                    {name}
                  </Badge>
                ))}
              </div>
            </div>
          )}

          <EvidenceList device={device} />
          <ServiceList device={device} />
          <RiskFindings device={device} />

          {/* Identity */}
          <div className="mt-6">
            <SectionHeading>Identity</SectionHeading>
            <div className="space-y-1">
              {identityRows.map((row) => (
                <div
                  key={row.label}
                  className="grid grid-cols-1 gap-1 border-b border-white/5 py-2 sm:grid-cols-[auto,1fr] sm:items-center"
                >
                  <span className="text-xs uppercase tracking-wider text-[#636366]">{row.label}</span>
                  <span className={`min-w-0 break-words text-sm text-white sm:text-right ${row.mono ? "break-all font-mono" : ""}`}>
                    {row.value}
                  </span>
                </div>
              ))}
              {device.mac_is_randomized && (
                <p className="pt-2 text-[11px] leading-relaxed text-[#636366]">
                  This device uses a randomized MAC address, so no manufacturer can be identified from it.
                </p>
              )}
            </div>
          </div>

          {/* Ports, including what was filtered rather than closed */}
          <div className="mt-6">
            <SectionHeading>Ports</SectionHeading>
            <div className="space-y-2 text-xs">
              <div className="flex flex-wrap items-start gap-2">
                <span className="w-16 shrink-0 font-mono text-[#636366]">open</span>
                <span className="min-w-0 flex-1 break-words font-mono text-safe">
                  {device.open_ports?.length ? device.open_ports.join(", ") : "none"}
                </span>
              </div>
              {device.filtered_ports?.length > 0 && (
                <div className="flex flex-wrap items-start gap-2">
                  <span className="w-16 shrink-0 font-mono text-[#636366]">filtered</span>
                  <span className="min-w-0 flex-1 break-words font-mono text-warning">
                    {device.filtered_ports.join(", ")}
                  </span>
                </div>
              )}
            </div>
          </div>

          {/* History */}
          <div className="mt-6 border-t border-white/5 pt-4">
            <SectionHeading>History</SectionHeading>
            <div className="space-y-2 text-xs">
              <div className="flex items-center justify-between gap-3">
                <span className="text-[#636366]">First seen</span>
                <span className="font-mono text-white">{formatDate(device.first_seen)}</span>
              </div>
              <div className="flex items-center justify-between gap-3">
                <span className="text-[#636366]">Last seen</span>
                <span className="font-mono text-white">{formatDateTime(device.last_seen)}</span>
              </div>
              <div className="flex items-center justify-between gap-3">
                <span className="text-[#636366]">Times seen</span>
                <span className="flex items-center gap-1 font-mono text-white">
                  <Clock size={12} weight="duotone" className="text-[#636366]" />
                  {device.sighting_count ?? 1}
                </span>
              </div>
            </div>
          </div>
        </div>
      </SheetContent>
    </Sheet>
  );
}
