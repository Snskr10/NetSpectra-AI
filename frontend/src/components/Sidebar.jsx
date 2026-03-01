import { NavLink } from "react-router-dom";

const links = [
  { to: "/", icon: "⌂", label: "Home" },
  { to: "/dashboard", icon: "◫", label: "Dash" },
  { to: "/traffic", icon: "⇄", label: "Traffic" },
  { to: "/alerts", icon: "⚠", label: "Alerts" },
  { to: "/about", icon: "i", label: "About" },
];

export default function Sidebar() {
  return (
    <nav className="fixed left-0 top-0 h-screen w-[68px] flex flex-col items-center py-5 gap-1.5 z-50"
         style={{ background: "rgba(3,3,3,0.92)", borderRight: "1px solid rgba(255,255,255,0.06)", backdropFilter: "blur(12px)" }}>

      <div className="mb-5 text-center">
        <div className="text-[#f3f4f6] font-bold text-sm" style={{ fontFamily: "Rajdhani" }}>NS</div>
        <div className="text-[9px] text-[#4b5563] tracking-widest">AI</div>
      </div>

      {links.map(lnk => (
        <NavLink key={lnk.to} to={lnk.to} end
          className={({ isActive }) =>
            `w-11 h-11 flex flex-col items-center justify-center rounded-lg text-xs transition-all duration-200 ` +
            (isActive
              ? "text-[#f5f5f5]"
              : "text-[#4b5563] hover:text-[#9ca3af] hover:bg-[rgba(255,255,255,0.03)]")
          }
          style={({ isActive }) => isActive ? { background: "rgba(255,255,255,0.08)", boxShadow: "inset 2px 0 0 0 rgba(239,68,68,0.9), 0 0 10px rgba(239,68,68,0.12)" } : {}}>
          <span className="text-base leading-none">{lnk.icon}</span>
          <span className="mt-0.5" style={{ fontSize: "9px" }}>{lnk.label}</span>
        </NavLink>
      ))}

      <div className="flex-1" />
      <div className="w-6 h-px" style={{ background: "rgba(255,255,255,0.04)" }} />
      <div className="text-[8px] mono mt-1" style={{ color: "#2d3748" }}>v1.0</div>
    </nav>
  );
}
