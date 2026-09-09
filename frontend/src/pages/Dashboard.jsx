import { useState, useEffect, useCallback, useRef } from "react";
import { toast } from "sonner";
import { motion, AnimatePresence } from "framer-motion";
import {
  Crosshair, Devices, VideoCamera, ShieldWarning,
  ShieldCheck, Play, ArrowsClockwise, Export, Funnel, X,
} from "@phosphor-icons/react";
import MetricCard from "@/components/MetricCard";
import DeviceTable from "@/components/DeviceTable";
import DeviceSheet from "@/components/DeviceSheet";
import ScanAnimation from "@/components/ScanAnimation";
import { API_URL } from "@/lib/api";
import { isCamera } from "@/lib/detection";
import {
  DropdownMenu, DropdownMenuContent, DropdownMenuItem,
  DropdownMenuTrigger, DropdownMenuSeparator, DropdownMenuLabel,
} from "@/components/ui/dropdown-menu";

const TERMINAL_STATES = ["completed", "failed", "cancelled"];

const FILTERS = [
  { value: "all", label: "All Devices" },
  { value: "cameras", label: "Cameras Only" },
  { value: "high-risk", label: "High Risk" },
  { value: "safe", label: "Low Risk" },
];

export default function Dashboard() {
  const [scanning, setScanning] = useState(false);
  const [scanProgress, setScanProgress] = useState(0);
  const [currentScan, setCurrentScan] = useState(null);
  const [selectedDevice, setSelectedDevice] = useState(null);
  const [sheetOpen, setSheetOpen] = useState(false);
  const [stats, setStats] = useState(null);
  const [filter, setFilter] = useState("all");
  const [subnet, setSubnet] = useState("");
  const [network, setNetwork] = useState(null);
  const logRef = useRef(null);

  const fetchStats = useCallback(async () => {
    try {
      const response = await fetch(`${API_URL}/stats`, { cache: "no-store" });
      if (!response.ok) throw new Error(`Stats request failed with ${response.status}`);
      setStats(await response.json());
    } catch (err) {
      console.error("Failed to fetch stats:", err);
    }
  }, []);

  // Detect the real local network instead of assuming 192.168.1.0/24.
  const fetchNetwork = useCallback(async () => {
    try {
      const response = await fetch(`${API_URL}/network`, { cache: "no-store" });
      if (!response.ok) throw new Error(`Network probe failed with ${response.status}`);
      const data = await response.json();
      setNetwork(data);
      if (data.detected_subnet) {
        setSubnet((current) => current || data.detected_subnet);
      }
    } catch (err) {
      console.error("Failed to detect local network:", err);
    }
  }, []);

  useEffect(() => {
    fetchStats();
    fetchNetwork();
  }, [fetchStats, fetchNetwork]);

  // Keep the live log scrolled to the newest line.
  useEffect(() => {
    if (logRef.current) {
      logRef.current.scrollTop = logRef.current.scrollHeight;
    }
  }, [currentScan?.logs?.length]);

  useEffect(() => {
    if (!scanning || !currentScan?.id) return undefined;

    let cancelled = false;

    const pollScan = async () => {
      try {
        const response = await fetch(`${API_URL}/scans/${currentScan.id}?t=${Date.now()}`, {
          cache: "no-store",
        });
        if (!response.ok) throw new Error(`Scan poll failed with ${response.status}`);
        const data = await response.json();
        if (cancelled) return;

        setCurrentScan(data);
        setScanProgress(data.progress || 0);

        if (!TERMINAL_STATES.includes(data.status)) return;

        setScanning(false);
        fetchStats();

        if (data.status === "completed") {
          const cams = data.cameras_found;
          if (cams > 0) {
            toast.error(`${cams} likely camera${cams > 1 ? "s" : ""} detected`, {
              description: "Open a device to see the detection evidence.",
            });
          } else {
            toast.success("Scan complete — no cameras detected", {
              description: `${data.total_devices} device${data.total_devices === 1 ? "" : "s"} found on the network.`,
            });
          }
        } else if (data.status === "cancelled") {
          toast.info("Scan cancelled");
        } else {
          toast.error("Scan failed", {
            description: data.error || data.logs?.[data.logs.length - 1] || "The scan job failed.",
          });
        }
      } catch (err) {
        if (cancelled) return;
        setScanning(false);
        toast.error("Scan failed", { description: err.message });
      }
    };

    pollScan();
    const interval = setInterval(pollScan, 1000);
    return () => {
      cancelled = true;
      clearInterval(interval);
    };
  }, [currentScan?.id, fetchStats, scanning]);

  const startScan = async () => {
    setScanning(true);
    setScanProgress(0);
    setCurrentScan(null);

    try {
      const response = await fetch(`${API_URL}/scans/start`, {
        method: "POST",
        cache: "no-store",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ subnet: subnet || "auto", interface: "auto" }),
      });
      const data = await response.json();
      if (!response.ok) {
        throw new Error(data?.detail || `Scan request failed with ${response.status}`);
      }
      setCurrentScan(data);
      setScanProgress(data.progress || 0);
    } catch (err) {
      setScanning(false);
      toast.error("Could not start scan", { description: err.message });
    }
  };

  const cancelScan = async () => {
    if (!currentScan?.id) return;
    try {
      const response = await fetch(`${API_URL}/scans/${currentScan.id}/cancel`, {
        method: "POST",
      });
      if (!response.ok) {
        const data = await response.json().catch(() => ({}));
        throw new Error(data?.detail || `Cancel failed with ${response.status}`);
      }
      toast.info("Stopping scan…");
    } catch (err) {
      toast.error("Could not cancel scan", { description: err.message });
    }
  };

  const exportScan = async () => {
    if (!currentScan) return;
    try {
      const response = await fetch(`${API_URL}/scans/${currentScan.id}/export`);
      if (!response.ok) throw new Error(`Export request failed with ${response.status}`);
      const data = await response.json();
      const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `scan-${currentScan.id.slice(0, 8)}.json`;
      a.click();
      URL.revokeObjectURL(url);
      toast.success("Scan exported");
    } catch {
      toast.error("Export failed");
    }
  };

  const devices = currentScan?.devices || [];
  const filteredDevices = devices.filter((d) => {
    if (filter === "cameras") return isCamera(d) || (d.camera_confidence ?? 0) >= 30;
    if (filter === "high-risk") return ["high", "critical"].includes(d.risk_level) || d.risk_score >= 45;
    if (filter === "safe") return !["high", "critical"].includes(d.risk_level) && (d.risk_score ?? 0) < 20;
    return true;
  });

  const scanMetrics = currentScan
    ? {
        total: currentScan.total_devices,
        cameras: currentScan.cameras_found,
        highRisk: currentScan.high_risk_count,
        safe: Math.max(currentScan.total_devices - currentScan.high_risk_count, 0),
      }
    : stats
    ? {
        total: stats.known_devices ?? stats.total_devices_found,
        cameras: stats.total_cameras_found,
        highRisk: stats.total_high_risk,
        safe: Math.max((stats.known_devices ?? stats.total_devices_found) - stats.total_high_risk, 0),
      }
    : { total: 0, cameras: 0, highRisk: 0, safe: 0 };

  const phaseLabel = currentScan?.logs?.[currentScan.logs.length - 1] || "Starting scan…";

  return (
    <div data-testid="dashboard" className="mx-auto min-h-screen w-full max-w-7xl p-4 md:p-6 lg:p-8">
      {/* Header */}
      <div className="mb-8 flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
        <div className="min-w-0">
          <h1 className="font-heading text-2xl font-black tracking-tight text-white sm:text-3xl">
            Network Scanner
          </h1>
          <p className="mt-1 font-body text-sm text-[#8A8A8E]">
            Discover every device on your network, then identify the cameras
          </p>
        </div>

        <div className="flex w-full flex-col gap-3 sm:w-auto sm:flex-row sm:items-center">
          <label className="flex min-h-11 w-full items-center gap-2 rounded-md border border-white/10 bg-app px-3 py-2 sm:w-auto">
            <span className="font-mono text-xs text-[#636366]">SUBNET</span>
            <input
              data-testid="subnet-input"
              type="text"
              value={subnet}
              onChange={(e) => setSubnet(e.target.value)}
              placeholder={network?.detected_subnet || "detecting…"}
              inputMode="text"
              autoComplete="off"
              disabled={scanning}
              className="min-w-0 flex-1 bg-transparent font-mono text-base text-white focus:outline-none disabled:opacity-60 sm:w-36 sm:text-sm"
            />
          </label>

          {currentScan && !scanning && (
            <button
              data-testid="export-btn"
              onClick={exportScan}
              className="flex min-h-11 w-full items-center justify-center gap-2 rounded-md border border-white/20 bg-transparent px-4 py-2 text-sm font-medium text-white transition-colors hover:bg-white/5 sm:w-auto"
            >
              <Export size={16} weight="duotone" />
              <span>Export</span>
            </button>
          )}

          {scanning ? (
            <button
              data-testid="cancel-scan-btn"
              onClick={cancelScan}
              className="flex min-h-11 w-full items-center justify-center gap-2 rounded-md border border-danger/40 bg-danger/10 px-6 py-2.5 text-sm font-bold text-danger transition-colors hover:bg-danger/20 sm:w-auto"
            >
              <X size={18} weight="bold" />
              Stop Scan
            </button>
          ) : (
            <button
              data-testid="start-scan-btn"
              onClick={startScan}
              className="flex min-h-11 w-full items-center justify-center gap-2 rounded-md bg-scan px-6 py-2.5 text-sm font-bold text-white transition-all hover:bg-[#0056B3] sm:w-auto"
            >
              <Play size={18} weight="fill" />
              Start Scan
            </button>
          )}
        </div>
      </div>

      {/* Scan in progress */}
      <AnimatePresence>
        {scanning && (
          <motion.div
            initial={{ opacity: 0, scale: 0.95 }}
            animate={{ opacity: 1, scale: 1 }}
            exit={{ opacity: 0, scale: 0.95 }}
            className="mb-8 flex flex-col items-center justify-center rounded-lg border border-white/10 bg-surface px-4 py-10 sm:py-16"
          >
            <ScanAnimation progress={scanProgress} />

            <p className="mt-12 break-all text-center font-mono text-sm text-[#8A8A8E]">
              Scanning {currentScan?.subnet || subnet}
            </p>
            <p className="mt-1 flex items-center gap-2 text-center font-mono text-xs text-[#636366]">
              <ArrowsClockwise size={12} weight="bold" className="animate-spin" />
              {phaseLabel}
            </p>

            <div className="mt-8 w-full max-w-2xl overflow-hidden rounded-lg border border-white/10 bg-app/80">
              <div className="border-b border-white/10 px-4 py-2 font-mono text-xs uppercase tracking-[0.2em] text-[#8A8A8E]">
                Live Scan Log
              </div>
              <div ref={logRef} className="max-h-56 space-y-2 overflow-y-auto px-4 py-3 text-left">
                {(currentScan?.logs?.length ? currentScan.logs : ["Waiting for first backend event…"]).map(
                  (line, index) => (
                    <div key={`${line}-${index}`} className="break-words font-mono text-xs text-[#C7C7CC]">
                      {line}
                    </div>
                  )
                )}
              </div>
            </div>
          </motion.div>
        )}
      </AnimatePresence>

      {/* Metrics */}
      {!scanning && (
        <div className="mb-6 grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <MetricCard icon={Devices} label="Devices Found" value={scanMetrics.total} color="scan" delay={0} testId="metric-devices" />
          <MetricCard icon={VideoCamera} label="Cameras Detected" value={scanMetrics.cameras} color="danger" delay={0.1} testId="metric-cameras" />
          <MetricCard icon={ShieldWarning} label="High Risk" value={scanMetrics.highRisk} color="warning" delay={0.2} testId="metric-high-risk" />
          <MetricCard icon={ShieldCheck} label="Low Risk" value={scanMetrics.safe} color="safe" delay={0.3} testId="metric-safe" />
        </div>
      )}

      {/* Capability notice - never pretend a protocol ran when it could not */}
      {!scanning && currentScan?.capabilities?.some((c) => !c.available) && (
        <div className="mb-6 rounded-lg border border-white/10 bg-surface p-3">
          <p className="font-mono text-[11px] uppercase tracking-[0.16em] text-[#636366]">
            Unavailable on this host
          </p>
          <p className="mt-1 text-xs text-[#8A8A8E]">
            {currentScan.capabilities
              .filter((c) => !c.available)
              .map((c) => `${c.name} (${c.detail})`)
              .join(" · ")}
          </p>
        </div>
      )}

      {/* Device list */}
      {!scanning && currentScan && (
        <div>
          <div className="mb-4 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
            <h2 className="font-heading text-lg font-bold text-white">Discovered Devices</h2>
            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <button
                  data-testid="filter-dropdown"
                  className="flex min-h-11 w-full items-center justify-center gap-2 rounded-md border border-white/10 bg-transparent px-3 py-2 font-mono text-xs uppercase tracking-wider text-[#8A8A8E] transition-colors hover:border-white/20 hover:text-white sm:w-auto"
                >
                  <Funnel size={14} weight="duotone" />
                  {FILTERS.find((f) => f.value === filter)?.label}
                </button>
              </DropdownMenuTrigger>
              <DropdownMenuContent className="border border-white/10 bg-surface text-white">
                <DropdownMenuLabel className="font-mono text-xs uppercase tracking-wider text-[#636366]">
                  Filter Devices
                </DropdownMenuLabel>
                <DropdownMenuSeparator className="bg-white/10" />
                {FILTERS.map((f) => (
                  <DropdownMenuItem
                    key={f.value}
                    data-testid={`filter-${f.value}`}
                    onClick={() => setFilter(f.value)}
                    className={`cursor-pointer text-sm hover:bg-white/5 hover:text-white ${
                      filter === f.value ? "text-scan" : "text-[#8A8A8E]"
                    }`}
                  >
                    {f.label}
                  </DropdownMenuItem>
                ))}
              </DropdownMenuContent>
            </DropdownMenu>
          </div>

          <DeviceTable
            devices={filteredDevices}
            onDeviceClick={(d) => {
              setSelectedDevice(d);
              setSheetOpen(true);
            }}
          />

          {filteredDevices.length === 0 && devices.length > 0 && (
            <p className="rounded-lg border border-white/10 bg-surface p-6 text-center text-sm text-[#8A8A8E]">
              No devices match this filter.
            </p>
          )}

          <div className="mt-3 text-right font-mono text-xs text-[#636366]">
            Showing {filteredDevices.length} of {devices.length} devices
          </div>
        </div>
      )}

      {/* Empty state */}
      {!scanning && !currentScan && (
        <motion.div
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          className="flex flex-col items-center justify-center rounded-lg border border-white/10 bg-surface py-20"
        >
          <div className="mb-6 flex h-20 w-20 items-center justify-center rounded-full border border-scan/20 bg-scan/10">
            <Crosshair size={36} weight="duotone" className="text-scan" />
          </div>
          <h3 className="mb-2 font-heading text-xl font-bold text-white">Ready to Scan</h3>
          <p className="mb-2 max-w-sm text-center text-sm text-[#8A8A8E]">
            Discover every device on your network and identify potential cameras.
          </p>
          {network?.detected_subnet && (
            <p className="mb-6 font-mono text-xs text-[#636366]">
              Detected network: {network.detected_subnet}
              {network.default_interface ? ` on ${network.default_interface}` : ""}
            </p>
          )}
          <button
            data-testid="empty-state-scan-btn"
            onClick={startScan}
            className="flex min-h-11 items-center gap-2 rounded-md bg-scan px-6 py-2.5 text-sm font-bold text-white transition-colors hover:bg-[#0056B3]"
          >
            <Crosshair size={18} weight="duotone" />
            Begin Network Scan
          </button>
        </motion.div>
      )}

      <DeviceSheet device={selectedDevice} open={sheetOpen} onClose={() => setSheetOpen(false)} />
    </div>
  );
}
