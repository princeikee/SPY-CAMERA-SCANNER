import { motion } from "framer-motion";
import {
  Table, TableBody, TableCell, TableHead,
  TableHeader, TableRow,
} from "@/components/ui/table";
import { Badge } from "@/components/ui/badge";
import {
  VideoCamera, Network, Broadcast, Printer, HardDrives, DeviceMobile,
  Desktop, Question, Cube,
} from "@phosphor-icons/react";
import {
  cameraConfidenceLevel, deviceTypeStyle, riskLevelStyle,
} from "@/lib/detection";

const TYPE_ICONS = {
  "IP Camera": { icon: VideoCamera, className: "text-danger" },
  "DVR/NVR": { icon: VideoCamera, className: "text-danger" },
  Router: { icon: Network, className: "text-scan" },
  "Access Point": { icon: Broadcast, className: "text-scan" },
  Printer: { icon: Printer, className: "text-scan" },
  NAS: { icon: HardDrives, className: "text-scan" },
  Phone: { icon: DeviceMobile, className: "text-scan" },
  Computer: { icon: Desktop, className: "text-scan" },
  "IoT Device": { icon: Cube, className: "text-scan" },
};

function TypeIcon({ type, size = 16 }) {
  const entry = TYPE_ICONS[type] || { icon: Question, className: "text-[#8A8A8E]" };
  const Icon = entry.icon;
  return <Icon size={size} weight="fill" className={entry.className} />;
}

/** Compact confidence bar. Blue ramp = camera identification. */
function ConfidenceBar({ value = 0 }) {
  const level = cameraConfidenceLevel(value);
  return (
    <div className="flex items-center justify-end gap-2">
      <div className="hidden h-1.5 w-12 overflow-hidden rounded-full bg-white/5 sm:block">
        <div
          className={`h-full rounded-full transition-all ${level.bar}`}
          style={{ width: `${value}%` }}
        />
      </div>
      <span className={`font-mono text-sm font-bold ${level.text}`}>{value}%</span>
    </div>
  );
}

function RiskChip({ level, score }) {
  const style = riskLevelStyle(level, score);
  return (
    <Badge className={`rounded-sm border px-2 py-0.5 font-mono text-[10px] ${style.chip}`}>
      {style.label}
    </Badge>
  );
}

function PortPills({ ports = [] }) {
  if (!ports.length) {
    return <span className="font-mono text-[11px] text-[#636366]">none</span>;
  }
  return (
    <div className="flex flex-wrap gap-1">
      {ports.slice(0, 4).map((port) => (
        <span
          key={port}
          className={`rounded-sm px-1.5 py-0.5 font-mono text-[11px] ${
            [554, 8554].includes(port)
              ? "bg-danger/20 text-danger"
              : [80, 443, 8080, 8000, 81, 8081].includes(port)
              ? "bg-warning/20 text-warning"
              : "bg-white/5 text-[#636366]"
          }`}
        >
          {port}
        </span>
      ))}
      {ports.length > 4 && (
        <span className="font-mono text-[11px] text-[#636366]">+{ports.length - 4}</span>
      )}
    </div>
  );
}

export default function DeviceTable({ devices = [], onDeviceClick }) {
  if (!devices.length) return null;

  return (
    <div data-testid="device-table" className="overflow-hidden rounded-lg border border-white/10 bg-surface">
      {/* Mobile cards */}
      <div className="divide-y divide-white/5 md:hidden">
        {devices.map((device, i) => (
          <motion.button
            key={device.id}
            type="button"
            data-testid={`device-card-${i}`}
            initial={{ opacity: 0, y: 8 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.3, delay: Math.min(i * 0.04, 0.4) }}
            onClick={() => onDeviceClick?.(device)}
            className="block w-full p-4 text-left transition-colors hover:bg-white/[0.03] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-scan/70"
            aria-label={`Open details for ${device.ip}`}
          >
            <div className="flex items-start justify-between gap-3">
              <div className="min-w-0">
                <div className="flex items-center gap-2">
                  <TypeIcon type={device.device_type} />
                  <span className="font-mono text-base text-white">{device.ip}</span>
                </div>
                <p className="mt-1 break-all font-mono text-xs text-[#636366]">{device.mac}</p>
              </div>
              <Badge className={`shrink-0 rounded-sm px-2 py-0.5 font-mono text-[11px] ${deviceTypeStyle(device.device_type)}`}>
                {device.device_type}
              </Badge>
            </div>

            {/* The two scores, side by side and clearly distinct. */}
            <div className="mt-3 grid grid-cols-2 gap-3">
              <div>
                <div className="text-[10px] font-mono uppercase tracking-[0.14em] text-[#636366]">
                  Camera
                </div>
                <ConfidenceBar value={device.camera_confidence ?? 0} />
              </div>
              <div>
                <div className="text-[10px] font-mono uppercase tracking-[0.14em] text-[#636366]">
                  Risk
                </div>
                <div className="mt-0.5 flex justify-end">
                  <RiskChip level={device.risk_level} score={device.risk_score} />
                </div>
              </div>
            </div>

            <div className="mt-3 flex flex-wrap items-center gap-2">
              <span className="min-w-0 truncate text-xs text-[#8A8A8E]">{device.vendor}</span>
            </div>
            <div className="mt-2">
              <PortPills ports={device.open_ports} />
            </div>
          </motion.button>
        ))}
      </div>

      {/* Desktop table */}
      <div className="hidden overflow-x-auto md:block">
        <Table>
          <TableHeader>
            <TableRow className="border-b border-white/10 hover:bg-transparent">
              {["Type", "IP Address", "Vendor", "Ports", "Camera Confidence", "Security Risk"].map((heading, index) => (
                <TableHead
                  key={heading}
                  className={`px-4 py-3 font-mono text-xs uppercase tracking-[0.2em] text-[#8A8A8E] ${
                    index >= 4 ? "text-right" : ""
                  } ${heading === "Vendor" ? "hidden lg:table-cell" : ""}`}
                >
                  {heading}
                </TableHead>
              ))}
            </TableRow>
          </TableHeader>
          <TableBody>
            {devices.map((device, i) => (
              <motion.tr
                key={device.id}
                data-testid={`device-row-${i}`}
                initial={{ opacity: 0, y: 8 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{ duration: 0.3, delay: Math.min(i * 0.04, 0.4) }}
                onClick={() => onDeviceClick?.(device)}
                onKeyDown={(event) => {
                  if (event.key === "Enter" || event.key === " ") {
                    event.preventDefault();
                    onDeviceClick?.(device);
                  }
                }}
                tabIndex={0}
                className="group cursor-pointer border-b border-white/5 transition-colors hover:bg-white/[0.03] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-scan/70"
              >
                <TableCell className="px-4 py-3">
                  <div className="flex items-center gap-2">
                    <TypeIcon type={device.device_type} />
                    <Badge className={`rounded-sm px-2 py-0.5 font-mono text-[11px] ${deviceTypeStyle(device.device_type)}`}>
                      {device.device_type}
                    </Badge>
                  </div>
                </TableCell>
                <TableCell className="px-4 py-3">
                  <span className="font-mono text-sm text-white">{device.ip}</span>
                  {device.hostname && (
                    <div className="truncate font-mono text-[11px] text-[#636366]">{device.hostname}</div>
                  )}
                </TableCell>
                <TableCell className="hidden px-4 py-3 lg:table-cell">
                  <span className="text-sm text-[#8A8A8E]">{device.vendor}</span>
                </TableCell>
                <TableCell className="px-4 py-3">
                  <PortPills ports={device.open_ports} />
                </TableCell>
                <TableCell className="px-4 py-3 text-right">
                  <ConfidenceBar value={device.camera_confidence ?? 0} />
                </TableCell>
                <TableCell className="px-4 py-3 text-right">
                  <RiskChip level={device.risk_level} score={device.risk_score} />
                </TableCell>
              </motion.tr>
            ))}
          </TableBody>
        </Table>
      </div>
    </div>
  );
}
