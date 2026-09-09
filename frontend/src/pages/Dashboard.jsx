import { useState, useEffect, useCallback, useRef } from "react";
import { toast } from "sonner";
import { motion, AnimatePresence } from "framer-motion";
import {
  Crosshair, Devices, VideoCamera, ShieldWarning,
  ShieldCheck, ArrowsClockwise, Export, Funnel, X, Play,
} from "@phosphor-icons/react";
import MetricCard from "@/components/MetricCard";
import DeviceTable from "@/components/DeviceTable";
import DeviceSheet from "@/components/DeviceSheet";
import ScanAnimation from "@/components/ScanAnimation";
import ScannerStatus from "@/components/ScannerStatus";
import { API_URL } from "@/lib/api";
import { isCamera } from "@/lib/detection";
import * as agentApi from "@/lib/agent";
import { AGENT_STATE } from "@/lib/agent";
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

  // Where the current scan is running: "agent" (user's LAN) or "cloud".
  const [scanSource, setScanSource] = useState(null);

  const [environment, setEnvironment] = useState(null);
  const [agent, setAgent] = useState({ state: AGENT_STATE.CHECKING, port: null, status: null });
  const [pairing, setPairing] = useState(false);
  const [pairError, setPairError] = useState(null);
  const [checking, setChecking] = useState(false);

  const logRef = useRef(null);
  const importedRef = useRef(new Set());

  const fetchStats = useCallback(async () => {
    try {
      const response = await fetch(`${API_URL}/stats`, { cache: "no-store" });
      if (!response.ok) throw new Error(`Stats request failed with ${response.status}`);
      setStats(await response.json());
    } catch (err) {
      console.error("Failed to fetch stats:", err);
    }
  }, []);

  /** Ask the backend whether it can scan a LAN itself, or is cloud-hosted. */
  const fetchEnvironment = useCallback(async () => {
    try {
      const response = await fetch(`${API_URL}/environment`, { cache: "no-store" });
      if (!response.ok) throw new Error(`Environment probe failed with ${response.status}`);
      const data = await response.json();
      setEnvironment(data);
      return data;
    } catch (err) {
      console.error("Failed to read backend environment:", err);
      return null;
    }
  }, []);

  const probeAgent = useCallback(async () => {
    setChecking(true);
    try {
      const result = await agentApi.probe();
      setAgent(result);
      if (result.state === AGENT_STATE.ONLINE) {
        const detected = result.status?.network?.detected_subnet;
        if (detected) setSubnet((current) => current || detected);
      }
      return result;
    } finally {
      setChecking(false);
    }
  }, []);

  useEffect(() => {
    fetchStats();
    fetchEnvironment();
    probeAgent();
  }, [fetchStats, fetchEnvironment, probeAgent]);

  useEffect(() => {
    if (logRef.current) logRef.current.scrollTop = logRef.current.scrollHeight;
  }, [currentScan?.logs?.length]);

  /** Push a finished agent scan into cloud history exactly once. */
  const importToCloud = useCallback(async (scan) => {
    if (!scan?.id || importedRef.current.has(scan.id)) return;
    importedRef.current.add(scan.id);
    try {
      const response = await fetch(`${API_URL}/scans/import`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(scan),
      });
      if (!response.ok) throw new Error(`Import failed with ${response.status}`);
      fetchStats();
    } catch (err) {
      // History is a convenience; a failed upload must not lose the results
      // the user is already looking at.
      console.warn("Could not save scan to cloud history:", err);
    }
  }, [fetchStats]);

  // Poll whichever surface is running the current scan.
  useEffect(() => {
    if (!scanning || !currentScan?.id) return undefined;

    let cancelled = false;

    const poll = async () => {
      try {
        const data =
          scanSource === "agent"
            ? await agentApi.getScan(agent.port, currentScan.id)
            : await fetch(`${API_URL}/scans/${currentScan.id}?t=${Date.now()}`, {
                cache: "no-store",
              }).then((r) => {
                if (!r.ok) throw new Error(`Scan poll failed with ${r.status}`);
                return r.json();
              });

        if (cancelled) return;
        setCurrentScan(data);
        setScanProgress(data.progress || 0);

        if (!TERMINAL_STATES.includes(data.status)) return;
        setScanning(false);

        if (data.status === "completed") {
          if (scanSource === "agent") await importToCloud(data);
          else fetchStats();

          const cams = data.cameras_found;
          if (cams > 0) {
            toast.error(`${cams} likely camera${cams > 1 ? "s" : ""} detected`, {
              description: "Open a device to see the detection evidence.",
            });
          } else {
            toast.success("Scan complete — no cameras detected", {
              description: `${data.total_devices} device${data.total_devices === 1 ? "" : "s"} found on your network.`,
            });
          }
        } else if (data.status === "cancelled") {
          toast.info("Scan cancelled");
        } else {
          toast.error("Scan failed", {
            description: data.error || "The scan job failed.",
          });
        }
      } catch (err) {
        if (cancelled) return;
        setScanning(false);
        toast.error("Lost contact with the scanner", { description: err.message });
        probeAgent();
      }
    };

    poll();
    const interval = setInterval(poll, 1000);
    return () => {
      cancelled = true;
      clearInterval(interval);
    };
  }, [
    currentScan?.id, scanning, scanSource, agent.port,
    fetchStats, importToCloud, probeAgent,
  ]);

  const startAgentScan = async () => {
    setScanning(true);
    setScanProgress(0);
    setCurrentScan(null);
    setScanSource("agent");
    try {
      const scan = await agentApi.startScan(agent.port, { subnet: subnet || "auto" });
      setCurrentScan(scan);
      setScanProgress(scan.progress || 0);
    } catch (err) {
      setScanning(false);
      if (err.status === 401) {
        setAgent((current) => ({ ...current, state: AGENT_STATE.UNPAIRED }));
        toast.error("Scanner needs pairing again", { description: err.message });
      } else {
        toast.error("Could not start scan", { description: err.message });
      }
    }
  };

  const startCloudScan = async () => {
    setScanning(true);
    setScanProgress(0);
    setCurrentScan(null);
    setScanSource("cloud");
    try {
      const response = await fetch(`${API_URL}/scans/start`, {
        method: "POST",
        cache: "no-store",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ subnet: subnet || "auto", interface: "auto" }),
      });
      const data = await response.json();
      if (!response.ok) {
        const detail = data?.detail;
        throw new Error(
          typeof detail === "string" ? detail : detail?.message || `Failed with ${response.status}`
        );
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
      if (scanSource === "agent") {
        await agentApi.cancelScan(agent.port, currentScan.id);
      } else {
        const response = await fetch(`${API_URL}/scans/${currentScan.id}/cancel`, { method: "POST" });
        if (!response.ok) throw new Error(`Cancel failed with ${response.status}`);
      }
      toast.info("Stopping scan…");
    } catch (err) {
      toast.error("Could not cancel scan", { description: err.message });
    }
  };

  const handlePair = async (code) => {
    setPairing(true);
    setPairError(null);
    try {
      await agentApi.pair(agent.port, code);
      toast.success("Scanner paired");
      await probeAgent();
    } catch (err) {
      setPairError(err.message);
    } finally {
      setPairing(false);
    }
  };

  const exportScan = async () => {
    if (!currentScan) return;
    try {
      const blob = new Blob([JSON.stringify(currentScan, null, 2)], { type: "application/json" });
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
  const agentOnline = agent.state === AGENT_STATE.ONLINE;
  // Only offer a direct cloud scan when the backend is genuinely on a LAN
  // (i.e. running locally in development).
  const cloudCanScan = Boolean(environment?.can_scan_lan);

  return (
    <div data-testid="dashboard" className="mx-auto min-h-screen w-full max-w-7xl p-4 md:p-6 lg:p-8">
      {/* Header */}
      <div className="mb-6 flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
        <div className="min-w-0">
          <h1 className="font-heading text-2xl font-black tracking-tight text-white sm:text-3xl">
            Network Scanner
          </h1>
          <p className="mt-1 font-body text-sm text-[#8A8A8E]">
            Discover every device on your network, then identify the cameras
          </p>
        </div>

        <div className="flex w-full flex-col gap-3 sm:w-auto sm:flex-row sm:items-center">
          {(agentOnline || cloudCanScan) && (
            <label className="flex min-h-11 w-full items-center gap-2 rounded-md border border-white/10 bg-app px-3 py-2 sm:w-auto">
              <span className="font-mono text-xs text-[#636366]">SUBNET</span>
              <input
                data-testid="subnet-input"
                type="text"
                value={subnet}
                onChange={(e) => setSubnet(e.target.value)}
                placeholder={agent.status?.network?.detected_subnet || "auto"}
                inputMode="text"
                autoComplete="off"
                disabled={scanning}
                className="min-w-0 flex-1 bg-transparent font-mono text-base text-white focus:outline-none disabled:opacity-60 sm:w-36 sm:text-sm"
              />
            </label>
          )}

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

          {scanning && (
            <button
              data-testid="cancel-scan-btn"
              onClick={cancelScan}
              className="flex min-h-11 w-full items-center justify-center gap-2 rounded-md border border-danger/40 bg-danger/10 px-6 py-2.5 text-sm font-bold text-danger transition-colors hover:bg-danger/20 sm:w-auto"
            >
              <X size={18} weight="bold" />
              Stop Scan
            </button>
          )}

          {!scanning && !agentOnline && cloudCanScan && (
            <button
              data-testid="start-scan-btn"
              onClick={startCloudScan}
              className="flex min-h-11 w-full items-center justify-center gap-2 rounded-md bg-scan px-6 py-2.5 text-sm font-bold text-white transition-all hover:bg-[#0056B3] sm:w-auto"
            >
              <Play size={18} weight="fill" />
              Start Scan
            </button>
          )}
        </div>
      </div>

      {/* Scanner connection state - the entry point to everything */}
      {!scanning && (
        <div className="mb-6">
          <ScannerStatus
            state={agent.state}
            port={agent.port}
            status={agent.status}
            environment={environment}
            scanning={checking}
            pairing={pairing}
            pairError={pairError}
            onPair={handlePair}
            onScan={startAgentScan}
            onRefresh={probeAgent}
          />
        </div>
      )}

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
              Scanning {currentScan?.subnet || subnet || "your network"}
            </p>
            <p className="mt-1 flex items-center gap-2 text-center font-mono text-xs text-[#636366]">
              <ArrowsClockwise size={12} weight="bold" className="animate-spin" />
              {phaseLabel}
            </p>
            {scanSource === "agent" && (
              <p className="mt-2 font-mono text-[10px] uppercase tracking-[0.16em] text-safe">
                running on your machine
              </p>
            )}

            <div className="mt-8 w-full max-w-2xl overflow-hidden rounded-lg border border-white/10 bg-app/80">
              <div className="border-b border-white/10 px-4 py-2 font-mono text-xs uppercase tracking-[0.2em] text-[#8A8A8E]">
                Live Scan Log
              </div>
              <div ref={logRef} className="max-h-56 space-y-2 overflow-y-auto px-4 py-3 text-left">
                {(currentScan?.logs?.length ? currentScan.logs : ["Waiting for the scanner…"]).map(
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

      {/* Capabilities the host could not provide */}
      {!scanning && currentScan?.capabilities?.some((c) => !c.available) && (
        <div className="mb-6 rounded-lg border border-white/10 bg-surface p-3">
          <p className="font-mono text-[11px] uppercase tracking-[0.16em] text-[#636366]">
            Unavailable on the scanning host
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

      {/* Empty state, only once we know the scanner is ready */}
      {!scanning && !currentScan && agentOnline && (
        <motion.div
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          className="flex flex-col items-center justify-center rounded-lg border border-white/10 bg-surface py-16"
        >
          <div className="mb-6 flex h-20 w-20 items-center justify-center rounded-full border border-scan/20 bg-scan/10">
            <Crosshair size={36} weight="duotone" className="text-scan" />
          </div>
          <h3 className="mb-2 font-heading text-xl font-bold text-white">Ready to Scan</h3>
          <p className="max-w-sm text-center text-sm text-[#8A8A8E]">
            Your local scanner is connected. Start a scan to discover every device on{" "}
            <span className="font-mono text-[#C7C7CC]">
              {agent.status?.network?.detected_subnet || "your network"}
            </span>
            .
          </p>
        </motion.div>
      )}

      <DeviceSheet device={selectedDevice} open={sheetOpen} onClose={() => setSheetOpen(false)} />
    </div>
  );
}
