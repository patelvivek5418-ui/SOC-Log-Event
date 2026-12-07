"use strict";

(() => {
  const $ = (selector) => document.querySelector(selector);
  const colors = {
    Critical: "#fb7185",
    High: "#f5b84b",
    Medium: "#70a7ff",
    Low: "#67d7a1",
  };
  const pageTitles = {
    dashboard: ["Overview", "Security overview", "Monitor your security posture and investigate recent activity."],
    alerts: ["Alerts", "Security alerts", "Review detections and update their investigation status."],
    events: ["Event log", "Event log", "Search and review events in the imported log data."],
    incidents: ["Incidents", "Incident queue", "Investigate alerts and track their resolution."],
    history: ["Activity history", "Activity history", "Review recent imports, detections, and analyst actions."],
  };
  let events = [];
  let history = [];
  const selectedAlertIds = new Set();
  const selectedHistoryIds = new Set();
  let visibleAlertIds = [];
  let visibleHistoryIds = [];
  let activePage = "dashboard";
  let toastTimer;
  let searchTimer;

  function showToast(message) {
    const toast = $("#toast");
    toast.textContent = message;
    toast.classList.add("show");
    window.clearTimeout(toastTimer);
    toastTimer = window.setTimeout(() => toast.classList.remove("show"), 3000);
  }

  function renderHistory() {
    const query = $("#history-search").value.trim().toLowerCase();
    const visible = history.filter((entry) => `${entry.action} ${entry.detail}`.toLowerCase().includes(query));
    const target = $("#history-body");
    visibleHistoryIds = visible.map((entry) => String(entry.id));
    target.replaceChildren();
    if (!visible.length) {
      const row = document.createElement("tr");
      const cell = document.createElement("td");
      cell.className = "empty-state";
      cell.colSpan = 6;
      cell.textContent = "No activity history matches this search.";
      row.append(cell);
      target.append(row);
      updateHistorySelectionControls(visible);
      return;
    }
    visible.forEach((entry) => {
      const row = document.createElement("tr");
      const selectionCell = document.createElement("td");
      const checkbox = document.createElement("input");
      checkbox.type = "checkbox";
      checkbox.dataset.historySelect = entry.id;
      checkbox.setAttribute("aria-label", `Select history entry ${entry.id}`);
      checkbox.checked = selectedHistoryIds.has(String(entry.id));
      selectionCell.append(checkbox);
      row.append(selectionCell);
      makeCell(row, String(entry.id));
      makeCell(row, entry.action.replaceAll("_", " "));
      makeCell(row, entry.detail || "—");
      makeCell(row, formatTimestamp(entry.timestamp));
      const actionCell = document.createElement("td");
      const remove = document.createElement("button");
      remove.className = "action-link delete-link";
      remove.type = "button";
      remove.dataset.deleteHistory = entry.id;
      remove.textContent = "Delete";
      actionCell.append(remove);
      row.append(actionCell);
      target.append(row);
    });
    updateHistorySelectionControls(visible);
  }

  function updateHistorySelectionControls(visibleEntries) {
    visibleHistoryIds = visibleEntries.map((entry) => String(entry.id));
    const selectedVisible = visibleHistoryIds.filter((id) => selectedHistoryIds.has(id)).length;
    const selectAll = $("#select-all-history");
    selectAll.checked = visibleHistoryIds.length > 0 && selectedVisible === visibleHistoryIds.length;
    selectAll.indeterminate = selectedVisible > 0 && selectedVisible < visibleHistoryIds.length;
    selectAll.disabled = visibleHistoryIds.length === 0;
    $("#selected-history-count").textContent = `${selectedHistoryIds.size} selected`;
    $("#bulk-delete-history-button").disabled = selectedHistoryIds.size === 0;
    document.querySelectorAll("[data-history-select]").forEach((checkbox) => {
      checkbox.checked = selectedHistoryIds.has(checkbox.dataset.historySelect);
    });
  }

  function formatTimestamp(value) {
    const date = new Date(value);
    return Number.isNaN(date.getTime())
      ? "Unknown"
      : `${date.toLocaleDateString([], { month: "short", day: "2-digit" })}, ${date.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}`;
  }

  function makeCell(row, text) {
    const cell = document.createElement("td");
    cell.textContent = text;
    row.append(cell);
    return cell;
  }

  function renderRows(target, rows, emptyMessage) {
    target.replaceChildren();
    const alertList = target.id === "list-body" && activePage === "alerts";
    if (!rows.length) {
      const row = document.createElement("tr");
      const cell = document.createElement("td");
      cell.className = "empty-state";
      cell.colSpan = alertList ? 8 : 6;
      cell.textContent = emptyMessage;
      row.append(cell);
      target.append(row);
      return;
    }

    rows.forEach((event) => {
      const row = document.createElement("tr");
      if (alertList) {
        const selectionCell = document.createElement("td");
        const checkbox = document.createElement("input");
        checkbox.type = "checkbox";
        checkbox.dataset.alertSelect = event.id;
        checkbox.setAttribute("aria-label", `Select alert ${event.id}`);
        checkbox.checked = selectedAlertIds.has(String(event.id));
        selectionCell.append(checkbox);
        row.append(selectionCell);
        makeCell(row, String(event.id));
      }

      const titleCell = document.createElement("td");
      const title = document.createElement("div");
      title.className = "event-title";
      title.textContent = event.title;
      const detail = document.createElement("div");
      detail.className = "event-sub";
      detail.textContent = event.detail || event.user || "Imported security event";
      titleCell.append(title, detail);
      row.append(titleCell);

      const severityCell = document.createElement("td");
      const severity = document.createElement("span");
      severity.className = `severity-badge sev-${colors[event.severity] ? event.severity.toLowerCase() : "low"}`;
      severity.textContent = colors[event.severity] ? event.severity : "Low";
      severityCell.append(severity);
      row.append(severityCell);
      makeCell(row, event.ip || "—");
      makeCell(row, formatTimestamp(event.timestamp));

      const statusCell = document.createElement("td");
      const status = document.createElement("span");
      status.className = `status-badge${event.status === "Resolved" ? " resolved" : ""}`;
      status.textContent = event.status;
      statusCell.append(status);
      row.append(statusCell);

      const actionCell = document.createElement("td");
      if (event.status !== "Resolved") {
        const resolve = document.createElement("button");
        resolve.className = "action-link";
        resolve.type = "button";
        resolve.dataset.resolve = event.id;
        resolve.textContent = "Resolve";
        actionCell.append(resolve);
      } else if (alertList) {
        const remove = document.createElement("button");
        remove.className = "action-link delete-link";
        remove.type = "button";
        remove.dataset.deleteAlert = event.id;
        remove.textContent = "Delete";
        actionCell.append(remove);
      }
      row.append(actionCell);
      target.append(row);
    });
  }

  function getPageEvents() {
    if (activePage === "alerts") {
      return events.filter((event) => {
        if (event.severity === "Critical") return $("#filter-critical").checked;
        if (["High", "Medium"].includes(event.severity)) return $("#filter-suspicious").checked;
        return event.severity === "Low" && $("#filter-low").checked;
      });
    }
    if (activePage === "incidents") {
      return events.filter((event) => ["Critical", "High"].includes(event.severity));
    }
    return events;
  }

  function renderList() {
    const query = $("#list-search").value.trim().toLowerCase();
    const filtered = getPageEvents()
      .filter((event) => [event.title, event.detail, event.ip, event.user, event.status].join(" ").toLowerCase().includes(query))
      .sort((a, b) => new Date(b.timestamp) - new Date(a.timestamp));
    renderRows($("#list-body"), filtered, activePage === "alerts" ? "No alerts to review." : "No security events have been imported.");
    if (activePage === "alerts") updateAlertSelectionControls(filtered);
  }

  function updateAlertSelectionControls(visibleAlerts) {
    visibleAlertIds = visibleAlerts
      .map((event) => String(event.id));
    const selectedVisible = visibleAlertIds.filter((id) => selectedAlertIds.has(id)).length;
    const selectAll = $("#select-all-alerts");
    selectAll.checked = visibleAlertIds.length > 0 && selectedVisible === visibleAlertIds.length;
    selectAll.indeterminate = selectedVisible > 0 && selectedVisible < visibleAlertIds.length;
    selectAll.disabled = visibleAlertIds.length === 0;
    $("#selected-alert-count").textContent = `${selectedAlertIds.size} selected`;
    const selectedEvents = events.filter((event) => selectedAlertIds.has(String(event.id)));
    $("#bulk-resolve-button").disabled = !selectedEvents.some((event) => event.status !== "Resolved");
    $("#bulk-delete-alerts-button").disabled = !selectedEvents.some((event) => event.status === "Resolved");
    document.querySelectorAll("[data-alert-select]").forEach((checkbox) => {
      checkbox.checked = selectedAlertIds.has(checkbox.dataset.alertSelect);
    });
  }

  function renderChart() {
    const svg = $("#activity-chart");
    const now = Date.now();
    const buckets = Array.from({ length: 12 }, (_, index) => {
      const start = now - (11 - index) * 2 * 60 * 60 * 1000;
      const end = start + 2 * 60 * 60 * 1000;
      const matching = events.filter((event) => {
        const time = new Date(event.timestamp).getTime();
        return time >= start && time < end;
      });
      return { events: matching.length, alerts: matching.filter((event) => event.severity !== "Low").length };
    });
    const maximum = Math.max(1, ...buckets.map((bucket) => bucket.events));
    const points = (key) => buckets.map((bucket, index) => {
      const x = 40 + index * (570 / (buckets.length - 1));
      const y = 145 - (bucket[key] / maximum) * 112;
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    }).join(" ");
    const lines = [25, 65, 105, 145].map((y) => `<line class="chart-grid" x1="39" y1="${y}" x2="610" y2="${y}"/>`).join("");
    const labels = [
      [5, String(maximum)],
      [5, String(Math.round(maximum * 2 / 3))],
      [5, String(Math.round(maximum / 3))],
      [11, "0"],
    ].map(([x, label], index) => `<text class="axis-label" x="${x}" y="${28 + index * 40}">${label}</text>`).join("");
    const times = [[35, "−24h"], [178, "−18h"], [325, "−12h"], [467, "−6h"], [582, "Now"]]
      .map(([x, label]) => `<text class="axis-label" x="${x}" y="170">${label}</text>`).join("");
    svg.innerHTML = `${lines}${labels}${times}<polyline class="events-line" points="${points("events")}"/><polyline class="alerts-line" points="${points("alerts")}"/>`;
  }

  function renderSummary() {
    const open = events.filter((event) => event.status !== "Resolved");
    const failed = events.filter((event) => event.type === "failed_login");
    const flaggedIps = new Set(failed.filter((event) => ["Critical", "High"].includes(event.severity)).map((event) => event.ip));
    $("#metric-events").textContent = events.length.toLocaleString();
    $("#metric-alerts").textContent = open.length.toLocaleString();
    $("#critical-count").textContent = `${open.filter((event) => event.severity === "Critical").length} critical`;
    $("#metric-failed").textContent = failed.length.toLocaleString();
    $("#metric-ips").textContent = flaggedIps.size.toLocaleString();
    $("#nav-alert-count").textContent = open.length || "";

    const severityCounts = Object.keys(colors).map((severity) => ({
      severity,
      count: events.filter((event) => event.severity === severity && severity !== "Low").length,
    }));
    const total = severityCounts.reduce((sum, item) => sum + item.count, 0);
    let position = 0;
    const stops = severityCounts.map(({ severity, count }) => {
      const start = position;
      position += total ? count / total * 360 : 0;
      return `${colors[severity]} ${start}deg ${position}deg`;
    });
    if (position < 360) stops.push(`#263345 ${position}deg 360deg`);
    $("#severity-donut").style.background = `conic-gradient(${stops.join(", ")})`;
    $("#donut-total").textContent = total.toLocaleString();
    $("#severity-legend").replaceChildren();
    severityCounts.filter((item) => item.severity !== "Low").forEach(({ severity, count }) => {
      const line = document.createElement("div");
      line.className = "severity-row";
      const name = document.createElement("span");
      name.className = "severity-name";
      const dot = document.createElement("i");
      dot.className = "severity-dot";
      dot.style.backgroundColor = colors[severity];
      name.append(dot, document.createTextNode(severity));
      const value = document.createElement("span");
      value.className = "severity-value";
      value.textContent = count;
      line.append(name, value);
      $("#severity-legend").append(line);
    });
    renderChart();

    const query = $("#event-search").value.trim().toLowerCase();
    const severity = $("#severity-filter").value;
    const visible = events
      .filter((event) => [event.title, event.detail, event.ip, event.user].join(" ").toLowerCase().includes(query))
      .filter((event) => severity === "all" || event.severity === severity)
      .sort((a, b) => new Date(b.timestamp) - new Date(a.timestamp))
      .slice(0, 8);
    renderRows($("#events-body"), visible, "No events match these filters.");
  }

  function updatePage() {
    const dashboard = activePage === "dashboard";
    const [breadcrumb, title, subtitle] = pageTitles[activePage];
    $("#breadcrumb").textContent = breadcrumb;
    $("#page-title").textContent = title;
    $("#page-subtitle").textContent = subtitle;
    $("#overview-section").classList.toggle("hidden", !dashboard);
    const showHistory = activePage === "history";
    const showAlerts = activePage === "alerts";
    $("#list-section").classList.toggle("hidden", dashboard || showHistory);
    $("#history-section").classList.toggle("hidden", !showHistory);
    $("#select-all-alerts-control").classList.toggle("hidden", !showAlerts);
    $("#alert-category-filters").classList.toggle("hidden", !showAlerts);
    $("#selected-alert-count").classList.toggle("hidden", !showAlerts);
    $("#bulk-resolve-button").classList.toggle("hidden", !showAlerts);
    $("#bulk-delete-alerts-button").classList.toggle("hidden", !showAlerts);
    $("#selection-column").classList.toggle("hidden", !showAlerts);
    $("#alert-id-column").classList.toggle("hidden", !showAlerts);
    $("#list-title").textContent = activePage === "alerts" ? "All alerts" : activePage === "incidents" ? "Incidents" : "All events";
    $("#list-caption").textContent = activePage === "alerts"
      ? "Filter Critical, Suspicious (High + Medium), and Low alerts. Resolve open or delete resolved alerts."
      : activePage === "incidents"
        ? "Critical and high-severity items to investigate."
        : "Events parsed from sample data and uploaded log files.";
    document.querySelectorAll(".nav-button").forEach((button) => {
      button.classList.toggle("active", button.dataset.page === activePage);
    });
    renderSummary();
    if (!dashboard && !showHistory) renderList();
    if (showHistory) refreshHistory().catch((error) => showToast(error.message));
  }

  async function refresh() {
    const response = await fetch("/api/events");
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || "Could not load events.");
    events = data.events;
    const alertIds = new Set(
      events
        .filter((event) => ["Critical", "High", "Medium", "Low"].includes(event.severity))
        .map((event) => String(event.id)),
    );
    selectedAlertIds.forEach((id) => {
      if (!alertIds.has(id)) selectedAlertIds.delete(id);
    });
    const historyIds = new Set(history.map((entry) => String(entry.id)));
    selectedHistoryIds.forEach((id) => {
      if (!historyIds.has(id)) selectedHistoryIds.delete(id);
    });
    updatePage();
  }

  async function refreshHistory() {
    const response = await fetch("/api/history");
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || "Could not load activity history.");
    history = data.history;
    const historyIds = new Set(history.map((entry) => String(entry.id)));
    selectedHistoryIds.forEach((id) => {
      if (!historyIds.has(id)) selectedHistoryIds.delete(id);
    });
    renderHistory();
  }

  async function recordAction(action, detail = "") {
    const response = await fetch("/api/history", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ action, detail }),
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || "Could not record activity.");
    if (activePage === "history") await refreshHistory();
  }

  function trackSearch(action) {
    window.clearTimeout(searchTimer);
    searchTimer = window.setTimeout(() => {
      recordAction(action).catch((error) => showToast(error.message));
    }, 600);
  }

  async function resolveEvent(id) {
    const response = await fetch(`/api/events/${encodeURIComponent(id)}/resolve`, { method: "POST" });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || "Could not update event.");
    await refresh();
    showToast("Event marked as resolved.");
  }

  async function deleteAlert(id) {
    if (!window.confirm(`Permanently delete resolved alert #${id}?`)) return;
    const response = await fetch(`/api/events/${encodeURIComponent(id)}`, { method: "DELETE" });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || "Could not delete resolved alert.");
    selectedAlertIds.delete(String(id));
    await refresh();
    showToast(`Deleted resolved alert #${id}.`);
  }

  async function resolveSelectedAlerts() {
    const ids = events
      .filter((event) => selectedAlertIds.has(String(event.id)) && event.status !== "Resolved")
      .map((event) => event.id);
    if (!ids.length) return;
    const response = await fetch("/api/events/bulk-resolve", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ids }),
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || "Could not resolve selected alerts.");
    ids.forEach((id) => selectedAlertIds.delete(String(id)));
    await refresh();
    showToast(`Resolved ${data.resolved} alert${data.resolved === 1 ? "" : "s"}.`);
  }

  async function deleteSelectedResolvedAlerts() {
    const ids = events
      .filter((event) => selectedAlertIds.has(String(event.id)) && event.status === "Resolved")
      .map((event) => event.id);
    if (!ids.length || !window.confirm(`Permanently delete ${ids.length} resolved alert${ids.length === 1 ? "" : "s"}?`)) return;
    const response = await fetch("/api/events/bulk-delete", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ids }),
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || "Could not delete resolved alerts.");
    ids.forEach((id) => selectedAlertIds.delete(String(id)));
    await refresh();
    showToast(`Deleted ${data.deleted} resolved alert${data.deleted === 1 ? "" : "s"}.`);
  }

  async function deleteHistoryEntry(id) {
    if (!window.confirm(`Permanently delete history entry #${id}?`)) return;
    const response = await fetch(`/api/history/${encodeURIComponent(id)}`, { method: "DELETE" });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || "Could not delete history entry.");
    selectedHistoryIds.delete(String(id));
    await refreshHistory();
    showToast(`Deleted history entry #${id}.`);
  }

  async function deleteSelectedHistoryEntries() {
    const ids = Array.from(selectedHistoryIds, Number);
    if (!ids.length || !window.confirm(`Permanently delete ${ids.length} selected history entr${ids.length === 1 ? "y" : "ies"}?`)) return;
    const response = await fetch("/api/history/bulk-delete", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ids }),
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || "Could not delete selected history entries.");
    ids.forEach((id) => selectedHistoryIds.delete(String(id)));
    await refreshHistory();
    showToast(`Deleted ${data.deleted} history entr${data.deleted === 1 ? "y" : "ies"}.`);
  }

  async function importFile(file) {
    const formData = new FormData();
    formData.append("file", file);
    const response = await fetch("/api/import", { method: "POST", body: formData });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || "Could not import log file.");
    await refresh();
    showToast(`Imported ${data.imported} event${data.imported === 1 ? "" : "s"}.`);
  }

  document.querySelectorAll(".nav-button").forEach((button) => {
    button.addEventListener("click", () => {
      activePage = button.dataset.page;
      recordAction("page_selected", activePage).catch((error) => showToast(error.message));
      updatePage();
    });
  });
  document.addEventListener("click", (event) => {
    const button = event.target.closest("[data-resolve]");
    if (button) resolveEvent(button.dataset.resolve).catch((error) => showToast(error.message));
    const deleteAlertButton = event.target.closest("[data-delete-alert]");
    if (deleteAlertButton) deleteAlert(deleteAlertButton.dataset.deleteAlert).catch((error) => showToast(error.message));
    const deleteHistoryButton = event.target.closest("[data-delete-history]");
    if (deleteHistoryButton) deleteHistoryEntry(deleteHistoryButton.dataset.deleteHistory).catch((error) => showToast(error.message));
  });
  document.addEventListener("change", (event) => {
    const checkbox = event.target.closest("[data-alert-select]");
    if (checkbox) {
      const id = checkbox.dataset.alertSelect;
      if (checkbox.checked) selectedAlertIds.add(id);
      else selectedAlertIds.delete(id);
      updateAlertSelectionControls(
        events.filter((item) => visibleAlertIds.includes(String(item.id))),
      );
      recordAction("alert_selected", `${id}:${checkbox.checked ? "selected" : "cleared"}`)
        .catch((error) => showToast(error.message));
      return;
    }
    const historyCheckbox = event.target.closest("[data-history-select]");
    if (!historyCheckbox) return;
    const id = historyCheckbox.dataset.historySelect;
    if (historyCheckbox.checked) selectedHistoryIds.add(id);
    else selectedHistoryIds.delete(id);
    updateHistorySelectionControls(
      history.filter((entry) => visibleHistoryIds.includes(String(entry.id))),
    );
    recordAction("history_entry_selected", `${id}:${historyCheckbox.checked ? "selected" : "cleared"}`)
      .catch((error) => showToast(error.message));
  });
  $("#select-all-alerts").addEventListener("change", (event) => {
    visibleAlertIds.forEach((id) => {
      if (event.target.checked) selectedAlertIds.add(id);
      else selectedAlertIds.delete(id);
    });
    updateAlertSelectionControls(
      events.filter((item) => visibleAlertIds.includes(String(item.id))),
    );
    recordAction("alerts_select_all", event.target.checked ? "selected" : "cleared")
      .catch((error) => showToast(error.message));
  });
  $("#select-all-history").addEventListener("change", (event) => {
    visibleHistoryIds.forEach((id) => {
      if (event.target.checked) selectedHistoryIds.add(id);
      else selectedHistoryIds.delete(id);
    });
    updateHistorySelectionControls(
      history.filter((entry) => visibleHistoryIds.includes(String(entry.id))),
    );
    recordAction("history_select_all", event.target.checked ? "selected" : "cleared")
      .catch((error) => showToast(error.message));
  });
  $("#filter-critical").addEventListener("change", (event) => {
    renderList();
    recordAction("alert_category_filter_selected", `critical:${event.target.checked ? "selected" : "cleared"}`)
      .catch((error) => showToast(error.message));
  });
  $("#filter-suspicious").addEventListener("change", (event) => {
    renderList();
    recordAction("alert_category_filter_selected", `suspicious:${event.target.checked ? "selected" : "cleared"}`)
      .catch((error) => showToast(error.message));
  });
  $("#filter-low").addEventListener("change", (event) => {
    renderList();
    recordAction("alert_category_filter_selected", `low:${event.target.checked ? "selected" : "cleared"}`)
      .catch((error) => showToast(error.message));
  });
  $("#bulk-resolve-button").addEventListener("click", () => {
    resolveSelectedAlerts().catch((error) => showToast(error.message));
  });
  $("#bulk-delete-alerts-button").addEventListener("click", () => {
    deleteSelectedResolvedAlerts().catch((error) => showToast(error.message));
  });
  $("#bulk-delete-history-button").addEventListener("click", () => {
    deleteSelectedHistoryEntries().catch((error) => showToast(error.message));
  });
  $("#event-search").addEventListener("input", renderSummary);
  $("#event-search").addEventListener("input", () => trackSearch("event_search_used"));
  $("#severity-filter").addEventListener("change", (event) => {
    renderSummary();
    recordAction("severity_filter_selected", event.target.value).catch((error) => showToast(error.message));
  });
  $("#list-search").addEventListener("input", () => {
    renderList();
    trackSearch("list_search_used");
  });
  $("#history-search").addEventListener("input", () => {
    renderHistory();
    trackSearch("history_search_used");
  });
  $("#view-all-button").addEventListener("click", () => {
    activePage = "events";
    updatePage();
  });
  $("#upload-button").addEventListener("click", () => {
    recordAction("file_picker_opened").catch((error) => showToast(error.message));
    $("#file-input").click();
  });
  $("#file-input").addEventListener("change", (event) => {
    const file = event.target.files[0];
    if (file) {
      recordAction("file_selected").catch((error) => showToast(error.message));
      importFile(file).catch((error) => showToast(error.message));
    }
    event.target.value = "";
  });

  refresh().catch((error) => showToast(error.message));
  window.setInterval(() => {
    refresh().catch((error) => showToast(error.message));
  }, 15000);
})();
