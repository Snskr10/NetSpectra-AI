import { useEffect, useState, useRef } from "react";
import { useOutletContext } from "react-router-dom";
import {
  fetchAlerts,
  fetchWatchlist,
  pinIp,
  unpinIp,
  suppressIp,
  unsuppressIp,
} from "../hooks/useApi";

const TYPE_C = { DOS: "#ef4444", PORT_SCAN: "#f59e0b", BRUTE_FORCE: "#a3a3a3", BOTNET: "#d4d4d4" };

function fmtTs(iso) {
  if (!iso) return "";
  try {
    const d = new Date(iso);
    const t = d.toLocaleTimeString("en-US", { hour12: false });
    const dt = d.toLocaleDateString("en-US", { month: "short", day: "numeric" });
    return `${dt} ${t}`;
  } catch { return iso; }
}

function downloadCsv() {
  const a = document.createElement("a");
  a.href = "http://localhost:8000/api/alerts/export?limit=500";
  a.download = "netspectra_alerts.csv";
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
}

export default function Alerts() {
  const { ws, setInspected, sound } = useOutletContext();
  const [alerts, setAlerts] = useState([]);
  const [typeF, setTypeF] = useState("ALL");
  const [lvlF, setLvlF] = useState("ALL");
  const [q, setQ] = useState("");
  const [mins, setMins] = useState("ALL");
  const [pins, setPins] = useState(new Set());
  const [muteSet, setMuteSet] = useState(new Set());
  const [busy, setBusy] = useState("");
  const initDone = useRef(false);

  const loadWatch = () => {
    fetchWatchlist().then(d => {
      setPins(new Set(d.pinned || []));
      setMuteSet(new Set(d.suppressed || []));
    }).catch(() => {});
  };

  const loadAlerts = () => {
    fetchAlerts(250, {
      q: q.trim() || undefined,
      risk_level: lvlF,
      attack_type: typeF,
      since_minutes: mins,
    }).then(d => {
      setAlerts(d);
      initDone.current = true;
    }).catch(() => {
      initDone.current = true;
    });
  };

  useEffect(() => {
    loadWatch();
    loadAlerts();
    const t = setInterval(loadAlerts, 6000);
    return () => clearInterval(t);
  }, []);

  useEffect(() => {
    const t = setTimeout(loadAlerts, 180);
    return () => clearTimeout(t);
  }, [typeF, lvlF, q, mins]);

  useEffect(() => {
    if (ws.events.length === 0) return;
    const ev = ws.events[0];
    if (ev.attack_type && ev.attack_type !== "NORMAL") {
      const src = ev.src_ip || "";
      if (muteSet.has(src)) return;
      setAlerts(prev => {
        const next = [{ ...ev, is_pinned: pins.has(src), is_suppressed: muteSet.has(src) }, ...prev];
        if (next.length > 500) next.length = 500;
        return next;
      });
      if (initDone.current) {
        if (ev.risk_level === "HIGH") sound.playHigh();
        else if (ev.risk_level === "MEDIUM") sound.playMed();
      }
    }
  }, [ws.events]);

  const filtered = alerts.filter(a => {
    const src = a.src_ip || "";
    if (muteSet.has(src)) return false;
    if (typeF !== "ALL" && a.attack_type !== typeF) return false;
    if (lvlF !== "ALL" && a.risk_level !== lvlF) return false;
    if (q.trim()) {
      const txt = q.toLowerCase();
      const hit = `${a.src_ip} ${a.dst_ip} ${a.attack_type} ${a.dst_port}`.toLowerCase().includes(txt);
      if (!hit) return false;
    }
    if (mins !== "ALL") {
      const ts = new Date(a.created_at || a.timestamp || 0).getTime();
      if (!ts) return false;
      const ago = Date.now() - ts;
      if (ago > Number(mins) * 60 * 1000) return false;
    }
    return true;
  }).sort((a, b) => {
    const ap = pins.has(a.src_ip) || a.is_pinned ? 1 : 0;
    const bp = pins.has(b.src_ip) || b.is_pinned ? 1 : 0;
    return bp - ap;
  });

  const types = ["ALL", "DOS", "PORT_SCAN", "BRUTE_FORCE", "BOTNET"];
  const levels = ["ALL", "HIGH", "MEDIUM", "LOW"];
  const windows = ["ALL", "5", "15", "60"];

  const togglePin = async (ip) => {
    if (!ip) return;
    setBusy(`p:${ip}`);
    try {
      if (pins.has(ip)) await unpinIp(ip);
      else await pinIp(ip);
      loadWatch();
    } finally {
      setBusy("");
    }
  };

  const toggleMute = async (ip) => {
    if (!ip) return;
    setBusy(`m:${ip}`);
    try {
      if (muteSet.has(ip)) await unsuppressIp(ip);
      else await suppressIp(ip);
      loadWatch();
      if (!muteSet.has(ip)) {
        setAlerts(prev => prev.filter(x => x.src_ip !== ip));
      }
    } finally {
      setBusy("");
    }
  };

  return (
    <div className="space-y-3">
      <div className="flex items-center justify-between">
        <h2 className="text-sm font-semibold tracking-wide" style={{ fontFamily: "Rajdhani", color: "#9ca3af" }}>
          ALERTS
        </h2>
        <div className="flex items-center gap-3">
          <span className="text-[10px] mono" style={{ color: "#4b5563" }}>{filtered.length} alerts</span>
          <button onClick={loadAlerts}
                  className="px-2.5 py-1 rounded text-[10px] font-medium uppercase tracking-wider"
                  style={{ color: "#d1d5db", border: "1px solid rgba(255,255,255,0.06)", background: "rgba(255,255,255,0.03)" }}>
            Refresh
          </button>
          <button onClick={downloadCsv}
                  className="flex items-center gap-1.5 px-2.5 py-1 rounded text-[10px] font-medium uppercase tracking-wider transition-colors"
                  style={{
                    color: "#d1d5db",
                    background: "rgba(255,255,255,0.04)",
                    border: "1px solid rgba(255,255,255,0.06)",
                  }}
                  onMouseEnter={e => { e.currentTarget.style.background = "rgba(255,255,255,0.08)"; }}
                  onMouseLeave={e => { e.currentTarget.style.background = "rgba(255,255,255,0.04)"; }}>
            <span style={{ fontSize: "12px" }}>↓</span>
            Export CSV
          </button>
        </div>
      </div>

      <div className="flex gap-3 items-center flex-wrap">
        <input
          value={q}
          onChange={e => setQ(e.target.value)}
          placeholder="Search src/dst/type/port"
          className="px-2.5 py-1.5 rounded text-[11px] w-56 outline-none"
          style={{ background: "rgba(255,255,255,0.02)", border: "1px solid rgba(255,255,255,0.06)", color: "#d1d5db" }}
        />
        <div className="flex gap-1">
          {types.map(t => (
            <button key={t} onClick={() => setTypeF(t)}
              className="px-2 py-1 rounded text-[10px] font-medium uppercase tracking-wider transition-colors"
              style={{
                background: typeF === t ? "rgba(255,255,255,0.06)" : "transparent",
                color: typeF === t ? "#d1d5db" : "#4b5563",
                border: `1px solid ${typeF === t ? "rgba(255,255,255,0.08)" : "rgba(255,255,255,0.03)"}`,
              }}>
              {t === "ALL" ? "All" : t.replace("_", " ")}
            </button>
          ))}
        </div>
        <div className="flex gap-1">
          {levels.map(l => (
            <button key={l} onClick={() => setLvlF(l)}
              className="px-2 py-1 rounded text-[10px] font-medium uppercase tracking-wider transition-colors"
              style={{
                background: lvlF === l ? "rgba(255,255,255,0.06)" : "transparent",
                color: lvlF === l ? "#d1d5db" : "#4b5563",
                border: `1px solid ${lvlF === l ? "rgba(255,255,255,0.08)" : "rgba(255,255,255,0.03)"}`,
              }}>
              {l === "ALL" ? "All" : l}
            </button>
          ))}
        </div>
        <div className="flex gap-1">
          {windows.map(w => (
            <button key={w} onClick={() => setMins(w)}
              className="px-2 py-1 rounded text-[10px] font-medium uppercase tracking-wider transition-colors"
              style={{
                background: mins === w ? "rgba(255,255,255,0.06)" : "transparent",
                color: mins === w ? "#d1d5db" : "#4b5563",
                border: `1px solid ${mins === w ? "rgba(255,255,255,0.08)" : "rgba(255,255,255,0.03)"}`,
              }}>
              {w === "ALL" ? "Any Time" : `${w}m`}
            </button>
          ))}
        </div>
      </div>

      <div className="space-y-1.5">
        {filtered.length === 0 && (
          <div className="card p-8 text-center text-[#4b5563]">No alerts match filters</div>
        )}
        {filtered.map((a, idx) => {
          const isHigh = a.risk_level === "HIGH";
          const color = TYPE_C[a.attack_type] || "#6b7280";
          const riskC = a.risk_score >= 70 ? "#ef4444" : a.risk_score >= 30 ? "#f59e0b" : "#10b981";

          return (
            <div key={`${a.id || idx}-${idx}`}
                 className={`card px-4 py-3 flex items-start gap-4 anim-slide-down cursor-pointer transition-all hover:border-[rgba(255,255,255,0.07)] ${isHigh ? "glow-crit" : ""}`}
                 style={{ animationDelay: `${Math.min(idx, 15) * 25}ms`, borderLeft: `3px solid ${color}` }}
                 onClick={() => setInspected(a)}>
              <div className="flex-1 min-w-0">
                <div className="flex items-center gap-2.5 mb-1">
                  <span className="text-[11px] font-bold uppercase tracking-wider" style={{ color }}>{a.attack_type?.replace("_", " ")}</span>
                  <span className="px-1.5 py-0.5 rounded text-[9px] font-semibold" style={{
                    color: isHigh ? "#ef4444" : a.risk_level === "MEDIUM" ? "#f59e0b" : "#10b981",
                    background: isHigh ? "rgba(239,68,68,0.1)" : a.risk_level === "MEDIUM" ? "rgba(245,158,11,0.08)" : "rgba(16,185,129,0.08)",
                  }}>{a.risk_level}</span>
                </div>
                <div className="flex items-center gap-3 text-[11px]">
                  <span className="text-[#4b5563]">src</span>
                  <span className="mono text-[#e5e5e5]">{a.src_ip}</span>
                  {(pins.has(a.src_ip) || a.is_pinned) && <span className="text-[9px] px-1.5 py-0.5 rounded" style={{ color: "#f59e0b", background: "rgba(245,158,11,0.1)" }}>PIN</span>}
                  {(muteSet.has(a.src_ip) || a.is_suppressed) && <span className="text-[9px] px-1.5 py-0.5 rounded" style={{ color: "#9ca3af", background: "rgba(156,163,175,0.1)" }}>MUTED</span>}
                  <span className="text-[#2d3748]">→</span>
                  <span className="mono text-[#6b7280]">{a.dst_ip}:{a.dst_port}</span>
                </div>
                {a.brief_reason && <p className="text-[10px] mt-1" style={{ color: "#4b5563" }}>{a.brief_reason}</p>}
                <div className="mt-2 flex gap-1.5">
                  <button
                    onClick={(e) => { e.stopPropagation(); togglePin(a.src_ip); }}
                    disabled={busy === `p:${a.src_ip}`}
                    className="px-2 py-0.5 rounded text-[10px]"
                    style={{ color: "#f59e0b", border: "1px solid rgba(245,158,11,0.3)", background: "rgba(245,158,11,0.06)" }}
                  >
                    {pins.has(a.src_ip) ? "Unpin IP" : "Pin IP"}
                  </button>
                  <button
                    onClick={(e) => { e.stopPropagation(); toggleMute(a.src_ip); }}
                    disabled={busy === `m:${a.src_ip}`}
                    className="px-2 py-0.5 rounded text-[10px]"
                    style={{ color: "#9ca3af", border: "1px solid rgba(156,163,175,0.25)", background: "rgba(156,163,175,0.06)" }}
                  >
                    {muteSet.has(a.src_ip) ? "Unmute Alerts" : "Mute Alerts"}
                  </button>
                </div>
              </div>
              <div className="text-right shrink-0">
                <div className="mono text-xs font-bold" style={{ color: riskC }}>{a.risk_score}</div>
                <div className="text-[10px]" style={{ color: "#4b5563" }}>{a.confidence != null ? (a.confidence * 100).toFixed(1) + "%" : "—"}</div>
                <div className="text-[10px] mono mt-0.5" style={{ color: "#374151" }}>{fmtTs(a.created_at || a.timestamp)}</div>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
