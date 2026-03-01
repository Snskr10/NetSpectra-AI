import { useEffect, useState } from "react";
import { useOutletContext } from "react-router-dom";
import {
  fetchPackets,
  fetchWatchlist,
  pinIp,
  unpinIp,
  suppressIp,
  unsuppressIp,
} from "../hooks/useApi";

const COLS = [
  { key: "created_at", label: "Time", w: "w-[85px]" },
  { key: "src_ip", label: "Source", w: "w-[115px]" },
  { key: "dst_ip", label: "Dest", w: "w-[115px]" },
  { key: "protocol", label: "Proto", w: "w-[48px]" },
  { key: "dst_port", label: "DPort", w: "w-[52px]" },
  { key: "pps", label: "PPS", w: "w-[72px]" },
  { key: "packet_size", label: "Size", w: "w-[64px]" },
  { key: "attack_type", label: "Type", w: "w-[90px]" },
  { key: "confidence", label: "Conf", w: "w-[50px]" },
  { key: "risk_score", label: "Risk", w: "w-[50px]" },
  { key: "risk_level", label: "Level", w: "w-[58px]" },
  { key: "action", label: "Action", w: "w-[132px]" },
];

function fmtTime(iso) {
  if (!iso) return "—";
  try { return new Date(iso).toLocaleTimeString("en-US", { hour12: false }); } catch { return iso; }
}
function fmtNum(v) {
  if (v == null) return "—";
  if (v > 999999) return (v / 1e6).toFixed(1) + "M";
  if (v > 999) return (v / 1e3).toFixed(1) + "K";
  return Number(v).toFixed(1);
}
function rowBg(r) {
  if (r.risk_level === "HIGH") return "rgba(239,68,68,0.05)";
  if (r.risk_level === "MEDIUM") return "rgba(245,158,11,0.04)";
  return "transparent";
}
function atkC(t) {
  return { DOS: "#ef4444", PORT_SCAN: "#f59e0b", BRUTE_FORCE: "#a3a3a3", BOTNET: "#d4d4d4", NORMAL: "#4b5563" }[t] || "#4b5563";
}

export default function Traffic() {
  const { ws, setInspected } = useOutletContext();
  const [rows, setRows] = useState([]);
  const [ready, setReady] = useState(false);
  const [q, setQ] = useState("");
  const [lvlF, setLvlF] = useState("ALL");
  const [mins, setMins] = useState("ALL");
  const [pins, setPins] = useState(new Set());
  const [muteSet, setMuteSet] = useState(new Set());
  const [busy, setBusy] = useState("");

  const levels = ["ALL", "HIGH", "MEDIUM", "LOW"];
  const windows = ["ALL", "5", "15", "60"];

  const loadWatch = () => {
    fetchWatchlist().then(d => {
      setPins(new Set(d.pinned || []));
      setMuteSet(new Set(d.suppressed || []));
    }).catch(() => {});
  };

  const loadRows = () => {
    fetchPackets(220, {
      q: q.trim() || undefined,
      risk_level: lvlF,
      since_minutes: mins,
    }).then(d => {
      setRows(d);
      setReady(true);
    }).catch(() => setReady(true));
  };

  useEffect(() => {
    loadWatch();
    loadRows();
    const t = setInterval(loadRows, 6000);
    return () => clearInterval(t);
  }, []);

  useEffect(() => {
    const t = setTimeout(loadRows, 160);
    return () => clearTimeout(t);
  }, [q, lvlF, mins]);

  useEffect(() => {
    if (ws.events.length === 0) return;
    const ev = ws.events[0];
    if (muteSet.has(ev.src_ip || "")) return;
    setRows(prev => {
      const next = [{ ...ev, is_pinned: pins.has(ev.src_ip || ""), is_suppressed: muteSet.has(ev.src_ip || "") }, ...prev];
      if (next.length > 300) next.length = 300;
      return next;
    });
  }, [ws.events, pins, muteSet]);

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
        setRows(prev => prev.filter(x => x.src_ip !== ip));
      }
    } finally {
      setBusy("");
    }
  };

  const filtered = rows.filter(r => {
    if (muteSet.has(r.src_ip || "")) return false;
    if (lvlF !== "ALL" && r.risk_level !== lvlF) return false;
    if (q.trim()) {
      const txt = q.toLowerCase();
      const hit = `${r.src_ip} ${r.dst_ip} ${r.attack_type} ${r.dst_port} ${r.protocol}`.toLowerCase().includes(txt);
      if (!hit) return false;
    }
    if (mins !== "ALL") {
      const ts = new Date(r.created_at || r.timestamp || 0).getTime();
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

  return (
    <div className="space-y-3">
      <div className="flex items-center justify-between">
        <h2 className="text-sm font-semibold tracking-wide" style={{ fontFamily: "Rajdhani", color: "#9ca3af" }}>
          LIVE TRAFFIC
        </h2>
        <div className="flex items-center gap-2">
          <span className="text-[10px] mono" style={{ color: "#4b5563" }}>{filtered.length} events</span>
          <button onClick={loadRows}
                  className="px-2.5 py-1 rounded text-[10px] font-medium uppercase tracking-wider"
                  style={{ color: "#d1d5db", border: "1px solid rgba(255,255,255,0.06)", background: "rgba(255,255,255,0.03)" }}>
            Refresh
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

      <div className="card overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-[11px]">
            <thead>
              <tr style={{ background: "rgba(8,8,8,0.75)" }}>
                {COLS.map(c => (
                  <th key={c.key}
                      className={`${c.w} text-left px-2 py-2 font-medium text-[#4b5563] uppercase tracking-wider border-b`}
                      style={{ borderColor: "rgba(255,255,255,0.03)", fontSize: "10px" }}>{c.label}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {filtered.map((r, i) => (
                <tr key={`${r.id || i}-${i}`}
                    className="border-b hover:bg-[rgba(255,255,255,0.02)] transition-colors cursor-pointer anim-slide-down"
                    style={{ borderColor: "rgba(255,255,255,0.02)", background: rowBg(r), animationDelay: `${Math.min(i, 12) * 15}ms` }}
                    onClick={() => setInspected(r)}>
                  <td className="px-2 py-1.5 mono text-[#6b7280]">{fmtTime(r.created_at || r.timestamp)}</td>
                  <td className="px-2 py-1.5 mono text-[#e5e5e5]">{r.src_ip}</td>
                  <td className="px-2 py-1.5 mono text-[#6b7280]">{r.dst_ip}</td>
                  <td className="px-2 py-1.5 text-[#9ca3af]">{r.protocol}</td>
                  <td className="px-2 py-1.5 mono text-[#6b7280]">{r.dst_port}</td>
                  <td className="px-2 py-1.5 mono text-[#9ca3af]">{fmtNum(r.pps)}</td>
                  <td className="px-2 py-1.5 mono text-[#6b7280]">{fmtNum(r.packet_size)}</td>
                  <td className="px-2 py-1.5 font-semibold" style={{ color: atkC(r.attack_type) }}>{r.attack_type}</td>
                  <td className="px-2 py-1.5 mono text-[#6b7280]">{r.confidence != null ? (r.confidence * 100).toFixed(0) + "%" : "—"}</td>
                  <td className="px-2 py-1.5 mono font-semibold" style={{
                    color: r.risk_score >= 70 ? "#ef4444" : r.risk_score >= 30 ? "#f59e0b" : "#10b981"
                  }}>{r.risk_score ?? "—"}</td>
                  <td className="px-2 py-1.5">
                    <span className="px-1.5 py-0.5 rounded text-[10px] font-semibold" style={{
                      color: r.risk_level === "HIGH" ? "#ef4444" : r.risk_level === "MEDIUM" ? "#f59e0b" : "#10b981",
                      background: r.risk_level === "HIGH" ? "rgba(239,68,68,0.1)" :
                                  r.risk_level === "MEDIUM" ? "rgba(245,158,11,0.08)" : "rgba(16,185,129,0.08)",
                    }}>{r.risk_level}</span>
                  </td>
                  <td className="px-2 py-1">
                    <div className="flex items-center gap-1.5">
                      {(pins.has(r.src_ip) || r.is_pinned) && <span className="text-[9px] px-1 py-0.5 rounded" style={{ color: "#f59e0b", background: "rgba(245,158,11,0.1)" }}>PIN</span>}
                      <button
                        onClick={(e) => { e.stopPropagation(); togglePin(r.src_ip); }}
                        disabled={busy === `p:${r.src_ip}`}
                        className="px-1.5 py-0.5 rounded text-[9px]"
                        style={{ color: "#f59e0b", border: "1px solid rgba(245,158,11,0.3)", background: "rgba(245,158,11,0.06)" }}
                      >
                        {pins.has(r.src_ip) ? "Unpin" : "Pin"}
                      </button>
                      <button
                        onClick={(e) => { e.stopPropagation(); toggleMute(r.src_ip); }}
                        disabled={busy === `m:${r.src_ip}`}
                        className="px-1.5 py-0.5 rounded text-[9px]"
                        style={{ color: "#9ca3af", border: "1px solid rgba(156,163,175,0.25)", background: "rgba(156,163,175,0.06)" }}
                      >
                        {muteSet.has(r.src_ip) ? "Unmute" : "Mute"}
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {!ready && <div className="text-center py-10 text-[#4b5563]">Loading...</div>}
        </div>
      </div>
    </div>
  );
}
