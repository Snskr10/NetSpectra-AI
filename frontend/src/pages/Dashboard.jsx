import { useEffect, useState } from "react";
import { useOutletContext } from "react-router-dom";
import {
  AreaChart, Area, XAxis, YAxis, Tooltip,
  ResponsiveContainer, CartesianGrid, PieChart, Pie, Cell,
} from "recharts";
import { fetchStats, fetchTraffic, fetchSystem } from "../hooks/useApi";

const PIE_COLORS = {
  NORMAL: "#737373", DOS: "#ef4444", PORT_SCAN: "#f59e0b",
  BRUTE_FORCE: "#a3a3a3", BOTNET: "#d4d4d4",
};

function Tip({ active, payload, label }) {
  if (!active || !payload?.length) return null;
  return (
    <div className="glass-solid px-3 py-2 text-[11px]">
      <p className="mono text-[#6b7280] mb-1">{label}</p>
      {payload.map((p, i) => (
        <p key={i} style={{ color: p.color }}>{p.name}: <span className="font-semibold">{p.value}</span></p>
      ))}
    </div>
  );
}

function KpiCard({ label, value, accent, delay }) {
  return (
    <div className="card px-5 py-4 anim-fade-in transition-all duration-200 hover:border-[rgba(255,255,255,0.08)]"
         style={{ animationDelay: `${delay}ms` }}>
      <div className="text-[10px] uppercase tracking-widest mb-1.5" style={{ color: "#4b5563" }}>{label}</div>
      <div className="kpi-num" style={{ color: accent || "#e5e7eb" }}>{value}</div>
    </div>
  );
}

function SysPanel({ sys }) {
  if (!sys) return null;
  const cap = sys.capture || {};
  const isLive = !sys.capture_mode?.startsWith("Sim");
  const items = [
    { k: "OS", v: sys.os },
    { k: "Host", v: sys.hostname },
    { k: "CPU", v: `${sys.cpu_cores} cores · ${sys.cpu_pct}%` },
    { k: "RAM", v: `${sys.ram_total_gb} GB · ${sys.ram_used_pct}%` },
    { k: "Disk Free", v: `${sys.disk_free_pct}%` },
    { k: "Mode", v: sys.capture_mode },
    { k: "Uptime", v: sys.uptime },
    { k: "WS Clients", v: sys.ws_clients },
    ...(isLive ? [
      { k: "Packets", v: cap.packets_captured?.toLocaleString() || "0" },
      { k: "Flows", v: cap.flows_completed?.toLocaleString() || "0" },
      { k: "Active", v: cap.active_flows || 0 },
      { k: "Admin", v: cap.admin ? "Yes" : "No" },
    ] : [
      { k: "Npcap", v: cap.npcap ? "Detected" : "Not found" },
      { k: "Admin", v: cap.admin ? "Yes" : "No" },
    ]),
  ];
  return (
    <div className="card p-4 anim-fade-in" style={{ animationDelay: "60ms" }}>
      <h3 className="text-[10px] uppercase tracking-widest mb-3" style={{ color: "#4b5563" }}>System Insights</h3>
      <div className="grid grid-cols-2 gap-x-6 gap-y-1 text-[11px]">
        {items.map(({ k, v }) => (
          <div key={k} className="flex justify-between py-0.5">
            <span style={{ color: "#6b7280" }}>{k}</span>
            <span className="mono" style={{ color: "#d1d5db" }}>{v}</span>
          </div>
        ))}
      </div>
    </div>
  );
}

export default function Dashboard() {
  const { setInspected } = useOutletContext();
  const [stats, setStats] = useState(null);
  const [traffic, setTraffic] = useState([]);
  const [sys, setSys] = useState(null);

  useEffect(() => {
    const load = () => {
      fetchStats().then(setStats).catch(() => {});
      fetchTraffic().then(setTraffic).catch(() => {});
      fetchSystem().then(setSys).catch(() => {});
    };
    load();
    const t = setInterval(load, 4000);
    return () => clearInterval(t);
  }, []);

  if (!stats) return <div className="flex items-center justify-center h-64 text-[#4b5563]">Loading...</div>;

  const breakdown = stats.attack_breakdown || {};
  const pieData = Object.entries(breakdown).filter(([k]) => k !== "NORMAL").map(([name, value]) => ({ name, value }));
  const topIps = stats.top_risky_ips || [];

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-4 gap-3">
        <KpiCard label="Local Flow Events" value={stats.total_events?.toLocaleString()} accent="#f3f4f6" delay={0} />
        <KpiCard label="Attack Event Ratio" value={`${stats.suspicious_pct}%`}
                 accent={stats.suspicious_pct > 15 ? "#ef4444" : "#f59e0b"} delay={60} />
        <KpiCard label="High-Risk Sources" value={topIps.filter(x => x.risk_level === "HIGH").length} accent="#ef4444" delay={120} />
        <SysPanel sys={sys} />
      </div>

      <div className="card p-4 anim-fade-in" style={{ animationDelay: "180ms" }}>
        <h3 className="text-[10px] uppercase tracking-widest mb-3" style={{ color: "#4b5563" }}>Traffic Over Time</h3>
        <ResponsiveContainer width="100%" height={200}>
          <AreaChart data={traffic}>
            <defs>
              <linearGradient id="gPkt" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="#a3a3a3" stopOpacity={0.25} />
                <stop offset="100%" stopColor="#a3a3a3" stopOpacity={0} />
              </linearGradient>
              <linearGradient id="gAtk" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="#ef4444" stopOpacity={0.25} />
                <stop offset="100%" stopColor="#ef4444" stopOpacity={0} />
              </linearGradient>
            </defs>
            <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.03)" />
            <XAxis dataKey="time" tick={{ fill: "#4b5563", fontSize: 10 }} />
            <YAxis tick={{ fill: "#4b5563", fontSize: 10 }} />
            <Tooltip content={<Tip />} />
            <Area type="monotone" dataKey="packets" name="Packets" stroke="#a3a3a3" fill="url(#gPkt)" strokeWidth={1.5} />
            <Area type="monotone" dataKey="attacks" name="Attacks" stroke="#ef4444" fill="url(#gAtk)" strokeWidth={1.5} />
          </AreaChart>
        </ResponsiveContainer>
      </div>

      <div className="grid grid-cols-5 gap-3">
        <div className="col-span-2 card p-4 anim-fade-in" style={{ animationDelay: "240ms" }}>
          <h3 className="text-[10px] uppercase tracking-widest mb-3" style={{ color: "#4b5563" }}>Attack Distribution</h3>
          {pieData.length > 0 ? (
            <div className="flex items-center">
              <ResponsiveContainer width="55%" height={160}>
                <PieChart>
                  <Pie data={pieData} dataKey="value" cx="50%" cy="50%" innerRadius={38} outerRadius={60} paddingAngle={3}>
                    {pieData.map(e => <Cell key={e.name} fill={PIE_COLORS[e.name] || "#6b7280"} stroke="none" />)}
                  </Pie>
                  <Tooltip content={<Tip />} />
                </PieChart>
              </ResponsiveContainer>
              <div className="flex-1 space-y-1.5 pl-2">
                {pieData.map(d => (
                  <div key={d.name} className="flex items-center gap-2 text-[11px]">
                    <span className="w-2 h-2 rounded-full" style={{ background: PIE_COLORS[d.name] }} />
                    <span className="text-[#6b7280] flex-1">{d.name}</span>
                    <span className="mono font-medium text-[#d1d5db]">{d.value.toLocaleString()}</span>
                  </div>
                ))}
              </div>
            </div>
          ) : (
            <div className="text-[#4b5563] text-xs h-36 flex items-center justify-center">No attacks yet</div>
          )}
        </div>

        <div className="col-span-3 card p-4 anim-fade-in" style={{ animationDelay: "300ms" }}>
          <h3 className="text-[10px] uppercase tracking-widest mb-3" style={{ color: "#4b5563" }}>Top Risky IPs</h3>
          <div className="overflow-auto" style={{ maxHeight: 190 }}>
            <table className="w-full text-[11px]">
              <thead>
                <tr className="text-[#4b5563] border-b" style={{ borderColor: "rgba(255,255,255,0.04)" }}>
                  <th className="text-left py-1.5 font-medium">IP</th>
                  <th className="text-right py-1.5 font-medium">Score</th>
                  <th className="text-center py-1.5 font-medium">Level</th>
                  <th className="text-right py-1.5 font-medium">Evts</th>
                  <th className="text-left py-1.5 pl-3 font-medium">Type</th>
                </tr>
              </thead>
              <tbody>
                {topIps.map((ip, idx) => {
                  const c = ip.risk_level === "HIGH" ? "#ef4444" : ip.risk_level === "MEDIUM" ? "#f59e0b" : "#10b981";
                  return (
                    <tr key={ip.ip} className="border-b cursor-pointer hover:bg-[rgba(255,255,255,0.02)] transition-colors"
                        style={{ borderColor: "rgba(255,255,255,0.02)" }}
                        onClick={() => setInspected({ src_ip: ip.ip, attack_type: ip.last_attack_type, risk_score: ip.current_risk_score, risk_level: ip.risk_level })}>
                      <td className="py-1.5 mono text-[#e5e5e5]">{ip.ip}</td>
                      <td className="py-1.5 text-right mono font-semibold" style={{ color: c }}>{ip.current_risk_score}</td>
                      <td className="py-1.5 text-center">
                        <span className="px-1.5 py-0.5 rounded text-[10px] font-semibold" style={{ background: `${c}12`, color: c }}>
                          {ip.risk_level}
                        </span>
                      </td>
                      <td className="py-1.5 text-right text-[#6b7280]">{ip.total_events}</td>
                      <td className="py-1.5 pl-3 text-[#9ca3af]">{ip.last_attack_type}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  );
}
