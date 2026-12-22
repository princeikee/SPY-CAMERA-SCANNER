import { useState } from "react";
import { motion } from "framer-motion";
import {
  CheckCircle, Warning, Copy, ArrowsClockwise, Terminal,
  DownloadSimple, Cloud, Plugs, Info,
} from "@phosphor-icons/react";
import { AGENT_STATE, DOWNLOAD, isWindows } from "@/lib/agent";

function Panel({ children, tone = "neutral", testId }) {
  const tones = {
    neutral: "border-white/10 bg-surface",
    good: "border-safe/30 bg-safe/[0.04]",
    warn: "border-warning/30 bg-warning/[0.04]",
  };
  return (
    <div data-testid={testId} className={`rounded-lg border p-4 sm:p-5 ${tones[tone]}`}>
      {children}
    </div>
  );
}

function CopyableCommand({ command }) {
  const [copied, setCopied] = useState(false);

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(command);
      setCopied(true);
      setTimeout(() => setCopied(false), 1600);
    } catch {
      /* clipboard unavailable; the text is selectable anyway */
    }
  };

  return (
    <div className="flex items-stretch gap-2">
      <code className="min-w-0 flex-1 overflow-x-auto whitespace-nowrap rounded-md border border-white/10 bg-app px-3 py-2 font-mono text-xs text-[#C7C7CC]">
        {command}
      </code>
      <button
        type="button"
        onClick={copy}
        aria-label="Copy command"
        className="flex shrink-0 items-center gap-1.5 rounded-md border border-white/10 px-3 text-xs text-[#8A8A8E] transition-colors hover:border-white/25 hover:text-white"
      >
        <Copy size={13} weight="duotone" />
        {copied ? "Copied" : "Copy"}
      </button>
    </div>
  );
}

/** Connected: show what the scanner can see and let the user scan. */
function Connected({ status, onScan, onRefresh, scanning }) {
  const net = status?.network || {};
  const available = (status?.capabilities || []).filter((c) => c.available).map((c) => c.name);

  return (
    <Panel tone="good" testId="scanner-connected">
      <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
        <div className="min-w-0">
          <div className="flex items-center gap-2">
            <CheckCircle size={18} weight="fill" className="text-safe" />
            <span className="font-heading text-sm font-bold text-white">
              Local Scanner Connected
            </span>
            <span className="rounded-sm border border-white/10 bg-white/5 px-1.5 py-0.5 font-mono text-[10px] text-[#8A8A8E]">
              v{status?.version || "?"}
            </span>
          </div>

          <div className="mt-3 grid grid-cols-2 gap-x-6 gap-y-2 sm:grid-cols-4">
            {[
              ["Interface", net.default_interface || "—"],
              ["Local IP", net.interfaces?.find((i) => i.name === net.default_interface)?.ip || "—"],
              ["Subnet", net.detected_subnet || "—"],
              ["Gateway", net.gateway || "—"],
            ].map(([label, value]) => (
              <div key={label} className="min-w-0">
                <div className="font-mono text-[10px] uppercase tracking-[0.14em] text-[#636366]">
                  {label}
                </div>
                <div className="truncate font-mono text-sm text-white" title={value}>
                  {value}
                </div>
              </div>
            ))}
          </div>

          {available.length > 0 && (
            <div className="mt-3 flex flex-wrap gap-1.5">
              {available.map((name) => (
                <span
                  key={name}
                  className="rounded-sm border border-safe/25 bg-safe/10 px-1.5 py-0.5 font-mono text-[10px] uppercase text-safe"
                >
                  {name}
                </span>
              ))}
            </div>
          )}
        </div>

        <div className="flex shrink-0 items-center gap-2">
          <button
            type="button"
            onClick={onRefresh}
            aria-label="Re-check scanner"
            className="flex min-h-11 items-center justify-center rounded-md border border-white/15 px-3 text-[#8A8A8E] transition-colors hover:border-white/30 hover:text-white"
          >
            <ArrowsClockwise size={16} weight="bold" />
          </button>
          <button
            data-testid="scan-network-btn"
            type="button"
            onClick={onScan}
            disabled={scanning}
            className="flex min-h-11 flex-1 items-center justify-center gap-2 rounded-md bg-scan px-5 py-2.5 text-sm font-bold text-white transition-colors hover:bg-[#0056B3] disabled:cursor-wait disabled:opacity-60 lg:flex-none"
          >
            <Plugs size={17} weight="duotone" />
            Scan My Network
          </button>
        </div>
      </div>
    </Panel>
  );
}

/** Reachable but not yet paired: take the code from the agent terminal. */
function Pairing({ port, onPair, error, busy }) {
  const [code, setCode] = useState("");

  return (
    <Panel tone="warn" testId="scanner-pairing">
      <div className="flex items-center gap-2">
        <Plugs size={18} weight="duotone" className="text-warning" />
        <span className="font-heading text-sm font-bold text-white">
          Scanner Found — Pairing Required
        </span>
      </div>
      <p className="mt-2 max-w-2xl text-sm leading-relaxed text-[#8A8A8E]">
        The scanner is running on port {port}. Enter the pairing code shown in the scanner
        window to authorise this site. This stops any other website from using your scanner.
      </p>

      <form
        className="mt-4 flex flex-col gap-2 sm:flex-row"
        onSubmit={(event) => {
          event.preventDefault();
          onPair(code);
        }}
      >
        <input
          data-testid="pairing-input"
          value={code}
          onChange={(event) => setCode(event.target.value.toUpperCase())}
          placeholder="XXXX-XXXX"
          maxLength={9}
          autoComplete="off"
          spellCheck={false}
          aria-label="Pairing code"
          className="min-h-11 w-full rounded-md border border-white/15 bg-app px-3 font-mono text-base tracking-[0.2em] text-white placeholder:text-[#48484A] focus:border-scan/60 focus:outline-none sm:w-52"
        />
        <button
          type="submit"
          disabled={busy || code.trim().length < 8}
          className="min-h-11 rounded-md bg-scan px-5 text-sm font-bold text-white transition-colors hover:bg-[#0056B3] disabled:opacity-40"
        >
          {busy ? "Pairing…" : "Pair Scanner"}
        </button>
      </form>

      {error && (
        <p className="mt-2 flex items-center gap-1.5 text-xs text-danger">
          <Warning size={13} weight="fill" />
          {error}
        </p>
      )}
    </Panel>
  );
}

/** Not running (or blocked): explain, don't imply the product is broken. */
function Unavailable({ state, environment, onRetry, checking }) {
  const blocked = state === AGENT_STATE.BLOCKED;
  const windows = isWindows();

  return (
    <Panel testId="scanner-required">
      <div className="flex items-center gap-2">
        <Cloud size={18} weight="duotone" className="text-scan" />
        <span className="font-heading text-sm font-bold text-white">
          Local Network Scanner
        </span>
        <span className="rounded-sm border border-white/10 bg-white/5 px-1.5 py-0.5 font-mono text-[10px] uppercase tracking-wider text-[#8A8A8E]">
          not connected
        </span>
      </div>

      <p className="mt-2 max-w-2xl text-sm leading-relaxed text-[#8A8A8E]">
        This website can display and manage scans, but your browser cannot directly inspect
        devices on your Wi-Fi network. Run the small LAN Sentinel Scanner on this computer to
        enable full network discovery.
      </p>

      <div className="mt-3 flex items-start gap-2 rounded-md border border-white/10 bg-app p-3">
        <Info size={14} weight="fill" className="mt-0.5 shrink-0 text-[#636366]" />
        <p className="text-xs leading-relaxed text-[#8A8A8E]">
          {blocked ? (
            <>
              Your browser blocks pages served over HTTPS from contacting <code className="font-mono">127.0.0.1</code>.
              Safari enforces this strictly. Use Chrome, Edge or Firefox, or open the app locally
              at <code className="font-mono">http://localhost:3000</code>.
            </>
          ) : (
            <>
              This is a browser security boundary, not a fault in the app. Web pages are
              deliberately prevented from probing your local network.
              {environment?.mode === "cloud" && (
                <>
                  {" "}
                  The hosted backend cannot stand in for it either: {environment.reason}
                </>
              )}
            </>
          )}
        </p>
      </div>

      {windows ? <WindowsSteps /> : <SourceSteps />}

      <div className="mt-4 flex flex-col gap-2 sm:flex-row">
        {windows && (
          <a
            data-testid="download-scanner-btn"
            href={DOWNLOAD.windowsExe}
            download={DOWNLOAD.windowsExeName}
            className="flex min-h-11 items-center justify-center gap-2 rounded-md bg-scan px-5 text-sm font-bold text-white transition-colors hover:bg-[#0056B3]"
          >
            <DownloadSimple size={17} weight="bold" />
            Download Scanner for Windows
          </a>
        )}
        <button
          data-testid="recheck-scanner-btn"
          type="button"
          onClick={onRetry}
          disabled={checking}
          className={
            windows
              ? "flex min-h-11 items-center justify-center gap-2 rounded-md border border-white/15 px-5 text-sm font-medium text-[#C7C7CC] transition-colors hover:border-white/30 hover:text-white disabled:opacity-60"
              : "flex min-h-11 items-center justify-center gap-2 rounded-md bg-scan px-5 text-sm font-bold text-white transition-colors hover:bg-[#0056B3] disabled:opacity-60"
          }
        >
          <ArrowsClockwise size={16} weight="bold" className={checking ? "animate-spin" : ""} />
          {checking ? "Checking…" : "I've started the scanner"}
        </button>
      </div>

      {windows ? (
        <details className="mt-4 text-xs text-[#636366]">
          <summary className="cursor-pointer select-none hover:text-[#8A8A8E]">
            On macOS or Linux, or prefer running from source?
          </summary>
          <div className="mt-3">
            <SourceSteps />
          </div>
        </details>
      ) : (
        <p className="mt-4 text-xs text-[#636366]">
          On Windows?{" "}
          <a href={DOWNLOAD.windowsExe} className="text-scan underline-offset-2 hover:underline">
            Download the ready-to-run scanner
          </a>{" "}
          instead.
        </p>
      )}
    </Panel>
  );
}

function StepList({ steps }) {
  return (
    <ol className="space-y-2.5">
      {steps.map((step, index) => (
        <li key={step.text} className="flex gap-3">
          <span className="mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-full border border-white/15 font-mono text-[10px] text-[#8A8A8E]">
            {index + 1}
          </span>
          <div className="min-w-0 flex-1">
            <p className="text-xs leading-relaxed text-[#C7C7CC]">{step.text}</p>
            {step.note && <p className="mt-1 text-xs leading-relaxed text-[#636366]">{step.note}</p>}
            {step.cmd && (
              <div className="mt-1.5">
                <CopyableCommand command={step.cmd} />
              </div>
            )}
          </div>
        </li>
      ))}
    </ol>
  );
}

/** Windows: one download, no Python or terminal needed. */
function WindowsSteps() {
  return (
    <div className="mt-4">
      <div className="mb-2 flex items-center gap-1.5 font-mono text-[10px] uppercase tracking-[0.16em] text-[#636366]">
        <DownloadSimple size={12} weight="duotone" />
        Set up in under a minute
      </div>
      <StepList
        steps={[
          { text: "Download the scanner below. Nothing else needs installing." },
          {
            text: `Open ${DOWNLOAD.windowsExeName} and keep its window open while you scan.`,
            note: 'If Windows shows "Windows protected your PC", click More info, then Run anyway. The scanner is new and not yet code-signed.',
          },
          { text: "Enter the pairing code it shows. This browser stays paired after that." },
        ]}
      />
    </div>
  );
}

/** Everything else: run the agent with Python. */
function SourceSteps() {
  return (
    <div className="mt-4">
      <div className="mb-2 flex items-center gap-1.5 font-mono text-[10px] uppercase tracking-[0.16em] text-[#636366]">
        <Terminal size={12} weight="duotone" />
        Run the scanner from source (Python 3.10+)
      </div>
      <StepList
        steps={[
          { text: "Clone the project", cmd: `git clone ${DOWNLOAD.repo}` },
          { text: "Install the scanner dependencies", cmd: "pip install -r backend/requirements.txt" },
          { text: "Run the scanner and keep the window open", cmd: DOWNLOAD.command },
        ]}
      />
      <p className="mt-3 text-xs text-[#636366]">
        The scanner prints a pairing code. Enter it here once and this browser stays paired.
      </p>
    </div>
  );
}

export default function ScannerStatus({
  state,
  port,
  status,
  environment,
  scanning,
  pairError,
  pairing,
  onPair,
  onScan,
  onRefresh,
}) {
  if (state === AGENT_STATE.CHECKING) {
    return (
      <Panel testId="scanner-checking">
        <div className="flex items-center gap-2 text-sm text-[#8A8A8E]">
          <ArrowsClockwise size={16} weight="bold" className="animate-spin text-scan" />
          Looking for the local scanner…
        </div>
      </Panel>
    );
  }

  const content =
    state === AGENT_STATE.ONLINE ? (
      <Connected status={status} onScan={onScan} onRefresh={onRefresh} scanning={scanning} />
    ) : state === AGENT_STATE.UNPAIRED ? (
      <Pairing port={port} onPair={onPair} error={pairError} busy={pairing} />
    ) : (
      <Unavailable
        state={state}
        environment={environment}
        onRetry={onRefresh}
        checking={scanning}
      />
    );

  return (
    <motion.div initial={{ opacity: 0, y: -6 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.25 }}>
      {content}
    </motion.div>
  );
}
