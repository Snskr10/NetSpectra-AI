import { Link } from "react-router-dom";

export default function Home() {
  return (
    <div className="h-full flex flex-col justify-center relative">
      <div className="hero-vignette" />
      <div className="hero-scanline" />
      <div className="max-w-6xl mx-auto w-full">
        <div className="anim-fade-in relative z-10">
          <div className="flex items-center justify-between gap-4">
            <p className="text-[11px] uppercase tracking-[0.24em] text-[#6b7280]">Security Operations Command</p>
            <div className="flex items-center gap-2 text-[11px]">
              <span className="relative flex h-2.5 w-2.5">
                <span className="absolute inset-0 rounded-full alarm-dot" style={{ background: "#ef4444", opacity: 0.45 }} />
                <span className="relative inline-flex rounded-full h-2.5 w-2.5" style={{ background: "#ef4444" }} />
              </span>
              <span className="mono" style={{ color: "#ef4444" }}>Threat Channel Active</span>
            </div>
          </div>

          <h1 className="mt-6 text-7xl leading-none text-[#f3f4f6]" style={{ fontFamily: "Rajdhani", fontWeight: 700 }}>
            NetSpectra AI
          </h1>
          <p className="mt-4 text-sm text-[#9ca3af] max-w-3xl leading-relaxed">
            Real-time packet intelligence with attack-aware classification and adaptive risk scoring.
            Built for focused traffic investigation, fast anomaly surfacing, and analyst-grade alert triage.
          </p>

          <div className="mt-6 grid grid-cols-3 gap-5 text-sm">
            <div>
              <div className="hero-pill">Detection Plane</div>
              <div className="mt-2 text-[#d1d5db]">Flow-level anomaly visibility with low-latency processing path.</div>
            </div>
            <div>
              <div className="hero-pill">Response Plane</div>
              <div className="mt-2 text-[#d1d5db]">Analyst timeline, threat color-coding, and quick event inspection.</div>
            </div>
            <div>
              <div className="hero-pill">Risk Plane</div>
              <div className="mt-2 text-[#d1d5db]">Per-source scoring with confidence and decay-aware behavior.</div>
            </div>
          </div>

          <div className="mt-8 flex items-center gap-3">
            <Link to="/dashboard" className="px-5 py-2.5 rounded text-sm font-semibold transition-all duration-200 hover:-translate-y-[1px]"
                  style={{ background: "#e5e7eb", color: "#0b0b0b" }}>
              Enter Command View
            </Link>
            <Link to="/traffic" className="px-5 py-2.5 rounded text-sm font-semibold transition-all duration-200 hover:-translate-y-[1px] border"
                  style={{ borderColor: "rgba(255,255,255,0.16)", color: "#d1d5db" }}>
              Live Traffic Stream
            </Link>
            <Link to="/alerts" className="px-5 py-2.5 rounded text-sm font-semibold transition-all duration-200 hover:-translate-y-[1px] border"
                  style={{ borderColor: "rgba(239,68,68,0.5)", color: "#ef4444", background: "rgba(239,68,68,0.08)" }}>
              Alerts Console
            </Link>
          </div>
        </div>
      </div>
    </div>
  );
}
