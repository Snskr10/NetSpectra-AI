import { useEffect, useState } from "react";
import { fetchIpDetail } from "../hooks/useApi";

function Row({ label, value, accent }) {
  return (
    <div className="flex justify-between py-1 border-b" style={{ borderColor: "rgba(255,255,255,0.03)" }}>
      <span className="text-[#6b7280]">{label}</span>
      <span className="mono font-medium" style={{ color: accent || "#d1d5db" }}>{value ?? "—"}</span>
    </div>
  );
}

function fmt(v) {
  if (v == null) return "—";
  if (typeof v === "number") {
    if (Math.abs(v) > 99999) return (v / 1000).toFixed(1) + "K";
    if (Math.abs(v) > 999) return v.toFixed(1);
    if (v === Math.floor(v)) return String(v);
    return v.toFixed(3);
  }
  return String(v);
}

function atkColor(t) {
  return { DOS: "#ef4444", PORT_SCAN: "#f59e0b", BRUTE_FORCE: "#a3a3a3", BOTNET: "#d4d4d4", NORMAL: "#6b7280" }[t] || "#6b7280";
}

export default function InspectorDrawer({ data, onClose }) {
  const [ipHistory, setIpHistory] = useState([]);

  useEffect(() => {
    if (!data?.src_ip) { setIpHistory([]); return; }
    fetchIpDetail(data.src_ip)
      .then(r => setIpHistory((r.recent_events || []).slice(0, 10)))
      .catch(() => setIpHistory([]));
  }, [data?.src_ip, data?.id]);

  if (!data) return null;

  return (
    <>
      <div className="fixed inset-0 z-40" style={{ background: "rgba(0,0,0,0.3)" }} onClick={onClose} />
      <div className="fixed top-0 right-0 h-full z-50 flex flex-col anim-slide-right"
           style={{ width: 380, background: "rgba(8,8,8,0.95)", backdropFilter: "blur(20px)", borderLeft: "1px solid rgba(255,255,255,0.06)" }}>

        <div className="flex items-center justify-between px-4 py-3 border-b" style={{ borderColor: "rgba(255,255,255,0.05)" }}>
          <h3 className="text-sm font-semibold tracking-wide" style={{ fontFamily: "Rajdhani", color: "#d1d5db" }}>
            EVENT INSPECTOR
          </h3>
          <button onClick={onClose} className="text-[#6b7280] hover:text-[#d1d5db] text-lg transition-colors leading-none">✕</button>
        </div>

        <div className="flex-1 overflow-y-auto px-4 py-3 space-y-4 text-[11px]">
          <div>
            <div className="text-[10px] uppercase tracking-widest mb-2" style={{ color: "#4b5563" }}>5-Tuple</div>
            <Row label="Source IP" value={data.src_ip} accent="#e5e5e5" />
            <Row label="Dest IP" value={data.dst_ip} />
            <Row label="Protocol" value={data.protocol} />
            <Row label="Src Port" value={data.src_port} />
            <Row label="Dst Port" value={data.dst_port} />
          </div>

          <div>
            <div className="text-[10px] uppercase tracking-widest mb-2" style={{ color: "#4b5563" }}>Feature Values</div>
            <Row label="Packets/sec" value={fmt(data.pps)} />
            <Row label="Bytes/sec" value={fmt(data.bps)} />
            <Row label="Packet Size" value={fmt(data.packet_size)} />
            <Row label="Avg Pkt Size" value={fmt(data.avg_packet_size)} />
            <Row label="Flow Duration" value={fmt(data.flow_duration) + "s"} />
          </div>

          <div>
            <div className="text-[10px] uppercase tracking-widest mb-2" style={{ color: "#4b5563" }}>Model Prediction</div>
            <Row label="Attack Type" value={data.attack_type} accent={atkColor(data.attack_type)} />
            <Row label="Confidence" value={data.confidence != null ? (data.confidence * 100).toFixed(1) + "%" : "—"}
                 accent={data.confidence >= 0.9 ? "#10b981" : data.confidence >= 0.7 ? "#f59e0b" : "#ef4444"} />
          </div>

          <div>
            <div className="text-[10px] uppercase tracking-widest mb-2" style={{ color: "#4b5563" }}>Risk Breakdown</div>
            <Row label="Risk Score" value={data.risk_score}
                 accent={data.risk_score >= 70 ? "#ef4444" : data.risk_score >= 30 ? "#f59e0b" : "#10b981"} />
            <Row label="Risk Level" value={data.risk_level}
                 accent={data.risk_level === "HIGH" ? "#ef4444" : data.risk_level === "MEDIUM" ? "#f59e0b" : "#10b981"} />
            <Row label="Base Weight" value={
              { NORMAL: 0, PORT_SCAN: 60, BRUTE_FORCE: 70, DOS: 90, BOTNET: 95 }[data.attack_type] ?? "—"
            } />
            <Row label="× Confidence" value={data.confidence != null ? `× ${data.confidence.toFixed(2)}` : "—"} />
            <Row label="Vol. Factor" value={data.pps != null ? `+${Math.min(data.pps * 0.05, 10).toFixed(2)}` : "—"} />
            <Row label="Decay Window" value="600s" />
          </div>

          {ipHistory.length > 0 && (
            <div>
              <div className="text-[10px] uppercase tracking-widest mb-2" style={{ color: "#4b5563" }}>
                Recent for {data.src_ip} ({ipHistory.length})
              </div>
              <div className="space-y-1">
                {ipHistory.map((ev, i) => (
                  <div key={i} className="flex items-center gap-2 py-1 border-b" style={{ borderColor: "rgba(255,255,255,0.02)" }}>
                    <span className="mono text-[10px]" style={{ color: "#4b5563" }}>
                      {ev.created_at ? String(ev.created_at).substring(11, 19) : "—"}
                    </span>
                    <span className="text-[10px] font-semibold" style={{ color: atkColor(ev.attack_type) }}>
                      {ev.attack_type}
                    </span>
                    <span className="flex-1" />
                    <span className="mono text-[10px]" style={{
                      color: ev.risk_score >= 70 ? "#ef4444" : ev.risk_score >= 30 ? "#f59e0b" : "#10b981"
                    }}>
                      {ev.risk_score}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>
    </>
  );
}
