import axios from "axios";

const api = axios.create({ baseURL: "http://localhost:8000" });

export const fetchStats = () => api.get("/api/stats").then(r => r.data);
export const fetchPackets = (n = 200, opts = {}) => {
  const p = new URLSearchParams({ limit: String(n) });
  if (opts.q) p.set("q", opts.q);
  if (opts.risk_level && opts.risk_level !== "ALL") p.set("risk_level", opts.risk_level);
  if (opts.since_minutes && opts.since_minutes !== "ALL") p.set("since_minutes", String(opts.since_minutes));
  return api.get(`/api/packets?${p.toString()}`).then(r => r.data);
};
export const fetchTraffic = () => api.get("/api/traffic").then(r => r.data);
export const fetchAlerts = (n = 100, opts = {}) => {
  const p = new URLSearchParams({ limit: String(n) });
  if (opts.q) p.set("q", opts.q);
  if (opts.risk_level && opts.risk_level !== "ALL") p.set("risk_level", opts.risk_level);
  if (opts.attack_type && opts.attack_type !== "ALL") p.set("attack_type", opts.attack_type);
  if (opts.since_minutes && opts.since_minutes !== "ALL") p.set("since_minutes", String(opts.since_minutes));
  return api.get(`/api/alerts?${p.toString()}`).then(r => r.data);
};
export const fetchIpDetail = (ip) => api.get(`/api/ip/${ip}`).then(r => r.data);
export const fetchSystem = () => api.get("/api/system").then(r => r.data);
export const fetchWatchlist = () => api.get("/api/watchlist").then(r => r.data);
export const pinIp = (ip) => api.post(`/api/watchlist/pin/${encodeURIComponent(ip)}`).then(r => r.data);
export const unpinIp = (ip) => api.delete(`/api/watchlist/pin/${encodeURIComponent(ip)}`).then(r => r.data);
export const suppressIp = (ip) => api.post(`/api/watchlist/suppress/${encodeURIComponent(ip)}`).then(r => r.data);
export const unsuppressIp = (ip) => api.delete(`/api/watchlist/suppress/${encodeURIComponent(ip)}`).then(r => r.data);
