import { useState } from "react";
import { Outlet } from "react-router-dom";
import Sidebar from "./Sidebar";
import InspectorDrawer from "./InspectorDrawer";
import useWebSocket from "../hooks/useWebSocket";
import useAlertSound from "../hooks/useAlertSound";

export default function Layout() {
  const ws = useWebSocket();
  const sound = useAlertSound();
  const [inspected, setInspected] = useState(null);
  const last = ws.events[0];
  const lvl = last?.risk_level || "LOW";
  const tone = lvl === "HIGH" ? "tone-high" : lvl === "MEDIUM" ? "tone-med" : "tone-low";

  return (
    <div className={`flex min-h-screen app-shell ${tone}`}>
      <Sidebar />
      <div className="ml-[68px] flex-1 flex flex-col">
        <main className="flex-1 px-5 py-5 overflow-y-auto">
          <Outlet context={{ ws, setInspected, sound }} />
        </main>
      </div>
      <InspectorDrawer data={inspected} onClose={() => setInspected(null)} />
    </div>
  );
}
