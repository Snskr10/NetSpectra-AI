export default function About() {
  return (
    <div className="space-y-4 max-w-6xl">
      <div className="card p-6 anim-fade-in">
        <p className="text-[11px] uppercase tracking-[0.2em] text-[#6b7280]">About Platform</p>
        <h1 className="mt-2 text-4xl text-[#f3f4f6]" style={{ fontFamily: "Rajdhani", fontWeight: 700 }}>
          NetSpectra AI
        </h1>
        <p className="mt-3 text-sm text-[#9ca3af] max-w-4xl leading-relaxed">
          NetSpectra AI is a real-time network monitoring platform that combines packet intelligence,
          multi-class attack detection, and per-source risk scoring into a single SOC-style workflow.
          It is designed for fast analyst triage with live stream visibility and event-level inspection.
        </p>
      </div>

      <div className="grid grid-cols-3 gap-3">
        <div className="card p-4 anim-fade-in" style={{ animationDelay: "60ms" }}>
          <div className="text-[10px] uppercase tracking-widest text-[#4b5563]">Capture</div>
          <div className="mt-2 text-xs text-[#d1d5db] leading-relaxed">
            Supports Scapy live capture with automatic fallback behavior and flow aggregation for steady feature extraction.
          </div>
        </div>
        <div className="card p-4 anim-fade-in" style={{ animationDelay: "120ms" }}>
          <div className="text-[10px] uppercase tracking-widest text-[#4b5563]">Detection</div>
          <div className="mt-2 text-xs text-[#d1d5db] leading-relaxed">
            Flags NORMAL, PORT_SCAN, DOS, BRUTE_FORCE, and BOTNET traffic patterns in real time.
          </div>
        </div>
        <div className="card p-4 anim-fade-in" style={{ animationDelay: "180ms" }}>
          <div className="text-[10px] uppercase tracking-widest text-[#4b5563]">Risk</div>
          <div className="mt-2 text-xs text-[#d1d5db] leading-relaxed">
            Converts model confidence and traffic intensity into rolling per-IP risk values for actionable alerting.
          </div>
        </div>
      </div>

    </div>
  );
}
