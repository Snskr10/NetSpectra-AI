export default function WsIndicator({ status }) {
  let color = "#ef4444";
  let text = "Disconnected";
  let pulse = false;

  if (status === "connected") {
    color = "#10b981";
    text = "Live";
    pulse = true;
  } else if (status === "reconnecting") {
    color = "#f59e0b";
    text = "Reconnecting";
  }

  return (
    <div className="flex items-center gap-2 text-xs" style={{ color: "#9ca3af" }}>
      <span className="relative flex h-2.5 w-2.5">
        {pulse && (
          <span className="absolute inset-0 rounded-full dot-live"
                style={{ background: color, opacity: 0.5 }} />
        )}
        <span className="relative inline-flex rounded-full h-2.5 w-2.5"
              style={{ background: color }} />
      </span>
      <span className="mono text-[11px]">{text}</span>
    </div>
  );
}
