import { useEffect, useState } from "react";
import { fetchSystem } from "../hooks/useApi";

function Dot({ color, pulse }) {
  return (
    <span className="relative flex h-2 w-2">
      {pulse && <span className="absolute inset-0 rounded-full dot-live" style={{ background: color, opacity: 0.4 }} />}
      <span className="relative inline-flex rounded-full h-2 w-2" style={{ background: color }} />
    </span>
  );
}

export default function OpsStrip({ ws, sound }) {
  const [sys, setSys] = useState(null);

  useEffect(() => {
    const load = () => fetchSystem().then(setSys).catch(() => {});
    load();
    const t = setInterval(load, 3000);
    return () => clearInterval(t);
  }, []);

  let wsColor = "#ef4444";
  let wsLabel = "Disconnected";
  if (ws.status === "connected") { wsColor = "#10b981"; wsLabel = "Live"; }
  else if (ws.status === "reconnecting") { wsColor = "#f59e0b"; wsLabel = "Reconnecting"; }

  const lastEvt = ws.events[0];
  const lastTs = lastEvt?.timestamp || lastEvt?.created_at || null;
  const state = lastEvt?.risk_level === "HIGH" ? "Critical" : lastEvt?.risk_level === "MEDIUM" ? "Elevated" : "Nominal";
  const stateC = state === "Critical" ? "#ef4444" : state === "Elevated" ? "#f59e0b" : "#10b981";

  return (
    <div className="flex items-center gap-5 px-5 py-2 border-b text-[11px]"
         style={{ borderColor: "rgba(255,255,255,0.06)", background: "rgba(4,4,4,0.82)", backdropFilter: "blur(10px)" }}>

      <div className="flex items-center gap-2" style={{ color: "#f3f4f6", fontFamily: "Rajdhani", fontWeight: 700, fontSize: "14px", letterSpacing: "0.06em" }}>
        NETSPECTRA AI
      </div>

      <div className="h-3 w-px" style={{ background: "#1f2937" }} />

      <div className="flex items-center gap-1.5">
        <Dot color={wsColor} pulse={ws.status === "connected"} />
        <span className="mono" style={{ color: wsColor }}>{wsLabel}</span>
      </div>

      <div className="h-3 w-px" style={{ background: "#1f2937" }} />

      <span style={{ color: "#6b7280" }}>
        Capture: <span className="mono" style={{ color: "#d1d5db" }}>{sys?.capture_mode || "—"}</span>
      </span>

      <span style={{ color: "#6b7280" }}>
        Threat: <span className="mono" style={{ color: stateC }}>{state}</span>
      </span>

      {sys && (
        <>
          <span style={{ color: "#6b7280" }}>
            CPU: <span className="mono" style={{ color: "#d1d5db" }}>{sys.cpu_pct}%</span>
          </span>
          <span style={{ color: "#6b7280" }}>
            RAM: <span className="mono" style={{ color: "#d1d5db" }}>{sys.ram_used_pct}%</span>
          </span>
          <span style={{ color: "#6b7280" }}>
            Up: <span className="mono" style={{ color: "#d1d5db" }}>{sys.uptime}</span>
          </span>
          {sys.capture && !sys.capture_mode?.startsWith("Sim") && (
            <span style={{ color: "#6b7280" }}>
              Pkts: <span className="mono" style={{ color: "#d4d4d4" }}>{sys.capture.packets_captured?.toLocaleString()}</span>
            </span>
          )}
        </>
      )}

      <div className="flex-1" />

      <button onClick={() => sound.setMuted(!sound.muted)}
              className="flex items-center gap-1 px-1.5 py-0.5 rounded transition-colors"
              style={{
                color: sound.muted ? "#4b5563" : "#10b981",
                background: sound.muted ? "transparent" : "rgba(16,185,129,0.08)",
                border: `1px solid ${sound.muted ? "rgba(255,255,255,0.03)" : "rgba(16,185,129,0.15)"}`,
              }}
              title={sound.muted ? "Unmute alerts" : "Mute alerts"}>
        <span className="text-[12px]">{sound.muted ? "🔇" : "🔊"}</span>
        <span className="text-[10px] tracking-wide">{sound.muted ? "MUTED" : "SOUND"}</span>
      </button>

      {lastTs && (
        <span style={{ color: "#4b5563" }}>
          Last: <span className="mono" style={{ color: "#6b7280" }}>{String(lastTs).substring(11, 19) || lastTs}</span>
        </span>
      )}

      {sys && (
        <span style={{ color: "#4b5563" }}>
          WS: <span className="mono" style={{ color: "#6b7280" }}>{sys.ws_clients}</span>
        </span>
      )}
    </div>
  );
}
