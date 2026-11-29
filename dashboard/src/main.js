import "./style.css";

const $ = (id) => document.getElementById(id);
const state = { alerts: [], stats: null };

function text(value, fallback = "—") {
  return value === null || value === undefined || value === "" ? fallback : String(value);
}

async function api(path, options = {}) {
  const response = await fetch(path, {
    ...options,
    headers: { "Content-Type": "application/json", ...(options.headers || {}) },
  });
  if (!response.ok) {
    const body = await response.json().catch(() => ({}));
    throw new Error(body.detail || `API request failed (${response.status})`);
  }
  return response.json();
}

function setConnection(ok, message) {
  const el = $("connection");
  el.textContent = message;
  el.className = `connection ${ok ? "online" : "offline"}`;
}

function renderCounts(stats) {
  $("total-alerts").textContent = text(stats.total_alerts, "0");
  $("new-alerts").textContent = text(stats.new_alerts, "0");
  $("recent-alerts").textContent = text(stats.alerts_last_24h, "0");
  const severity = stats.alerts_by_severity || {};
  $("high-alerts").textContent = Number(severity.critical || 0) + Number(severity.high || 0);
  renderBreakdown("severity-chart", severity, ["critical", "high", "medium", "low", "info", "unknown"]);
  renderBreakdown("status-chart", stats.alerts_by_status || {}, ["new", "investigating", "resolved", "false_positive"]);
}

function renderBreakdown(id, values, order) {
  const root = $(id);
  root.replaceChildren();
  const max = Math.max(1, ...Object.values(values).map(Number));
  for (const key of order) {
    const value = Number(values[key] || 0);
    const row = document.createElement("div");
    row.className = "breakdown-row";
    const label = document.createElement("span");
    label.className = "breakdown-label";
    label.textContent = key.replaceAll("_", " ");
    const track = document.createElement("span");
    track.className = "bar-track";
    const bar = document.createElement("span");
    bar.className = `bar-fill ${key.toLowerCase()}`;
    bar.style.width = `${(value / max) * 100}%`;
    track.append(bar);
    const count = document.createElement("strong");
    count.textContent = String(value);
    row.append(label, track, count);
    root.append(row);
  }
}

function badge(value, kind) {
  const span = document.createElement("span");
  span.className = `pill ${kind} ${String(value || "").toLowerCase().replaceAll("_", "-")}`;
  span.textContent = text(value, "unknown");
  return span;
}

function makeCell(content) {
  const td = document.createElement("td");
  if (content instanceof Node) td.append(content);
  else td.textContent = text(content);
  return td;
}

function renderAlerts() {
  const body = $("alerts-body");
  body.replaceChildren();
  const severityFilter = $("severity-filter").value;
  const statusFilter = $("status-filter").value;
  const visible = state.alerts.filter((alert) =>
    (!severityFilter || String(alert.severity).toLowerCase() === severityFilter) &&
    (!statusFilter || alert.status === statusFilter)
  );
  if (!visible.length) {
    const row = document.createElement("tr");
    const cell = makeCell("No alerts match the selected filters.");
    cell.colSpan = 7;
    cell.className = "empty";
    row.append(cell);
    body.append(row);
    return;
  }
  for (const alert of visible) {
    const row = document.createElement("tr");
    const title = document.createElement("div");
    title.className = "alert-title";
    title.textContent = text(alert.attack_type, "Unclassified alert");
    const sub = document.createElement("small");
    sub.textContent = `#${alert.id} · ${text(alert.occurrence_count, "1")} occurrence(s)`;
    const titleWrap = document.createElement("div");
    titleWrap.append(title, sub);
    const endpoints = document.createElement("div");
    endpoints.className = "endpoints";
    endpoints.textContent = `${text(alert.src_ip)} → ${text(alert.dst_ip)}`;
    const severity = badge(alert.severity, "severity");
    const status = badge(alert.status, "status");
    const action = document.createElement("select");
    action.className = "status-select";
    action.setAttribute("aria-label", `Update status for alert ${alert.id}`);
    for (const value of ["new", "investigating", "resolved", "false_positive"]) {
      const option = document.createElement("option");
      option.value = value;
      option.textContent = value.replaceAll("_", " ");
      option.selected = value === alert.status;
      action.append(option);
    }
    action.addEventListener("change", () => updateStatus(alert.id, action.value, action));
    row.append(
      makeCell(titleWrap),
      makeCell(severity),
      makeCell(endpoints),
      makeCell(alert.protocol),
      makeCell(alert.occurrence_count),
      makeCell(status),
      makeCell(action),
    );
    body.append(row);
  }
}

async function updateStatus(id, status, select) {
  select.disabled = true;
  $("feedback").textContent = `Updating alert #${id}…`;
  try {
    await api(`/api/v1/alerts/${id}`, {
      method: "PATCH",
      body: JSON.stringify({ status }),
    });
    $("feedback").textContent = `Alert #${id} updated.`;
    await refresh();
  } catch (error) {
    $("feedback").textContent = error.message;
    select.disabled = false;
  }
}

async function refresh() {
  $("refresh").disabled = true;
  $("feedback").textContent = "Refreshing dashboard…";
  try {
    const [health, stats, alerts] = await Promise.all([
      api("/health"),
      api("/api/v1/dashboard/stats?recent_limit=10"),
      api("/api/v1/alerts?limit=100&offset=0&sort_by=created_at&sort_order=desc"),
    ]);
    state.stats = stats;
    state.alerts = alerts.items || [];
    renderCounts(stats);
    renderAlerts();
    setConnection(true, `API online · ${text(health.version)}`);
    $("feedback").textContent = `Loaded ${state.alerts.length} of ${alerts.total} alert(s).`;
  } catch (error) {
    setConnection(false, "API unavailable");
    $("feedback").textContent = `${error.message}. Start the backend on http://127.0.0.1:8000 and refresh.`;
    $("alerts-body").replaceChildren();
    const row = document.createElement("tr");
    const cell = makeCell("Unable to load alerts. Check the backend and API configuration.");
    cell.colSpan = 7;
    cell.className = "empty";
    row.append(cell);
    $("alerts-body").append(row);
  } finally {
    $("refresh").disabled = false;
  }
}

$("refresh").addEventListener("click", refresh);
$("severity-filter").addEventListener("change", renderAlerts);
$("status-filter").addEventListener("change", renderAlerts);
refresh();
