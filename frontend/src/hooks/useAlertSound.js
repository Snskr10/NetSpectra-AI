import { useRef, useCallback, useState } from "react";

let _actx = null;
function getCtx() {
  if (!_actx) _actx = new (window.AudioContext || window.webkitAudioContext)();
  return _actx;
}

function playTone(freq, dur, vol) {
  try {
    const ctx = getCtx();
    const osc = ctx.createOscillator();
    const gain = ctx.createGain();
    osc.type = "sine";
    osc.frequency.value = freq;
    gain.gain.setValueAtTime(vol, ctx.currentTime);
    gain.gain.exponentialRampToValueAtTime(0.001, ctx.currentTime + dur);
    osc.connect(gain);
    gain.connect(ctx.destination);
    osc.start(ctx.currentTime);
    osc.stop(ctx.currentTime + dur);
  } catch {}
}

export default function useAlertSound() {
  const [muted, setMuted] = useState(false);
  const lastPlayed = useRef(0);

  const playHigh = useCallback(() => {
    if (muted) return;
    const now = Date.now();
    if (now - lastPlayed.current < 2000) return;
    lastPlayed.current = now;
    playTone(880, 0.15, 0.12);
    setTimeout(() => playTone(1100, 0.12, 0.08), 160);
  }, [muted]);

  const playMed = useCallback(() => {
    if (muted) return;
    const now = Date.now();
    if (now - lastPlayed.current < 3000) return;
    lastPlayed.current = now;
    playTone(660, 0.12, 0.06);
  }, [muted]);

  return { muted, setMuted, playHigh, playMed };
}
