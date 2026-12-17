// Rate Limit Guard: observes 429 responses and keeps only bounded counters.
// Response bodies are parsed for retry_after but never persisted.

const settings = phoenix.settings.define({
  notify: {
    type: "switch",
    title: "Notify On Rate Limits",
    description: "Show a warning when Discord returns HTTP 429.",
    default: true
  },
  countByEndpoint: {
    type: "switch",
    title: "Count By Endpoint Type",
    description: "Keep separate counters with numeric ids redacted.",
    default: true
  },
  notifyErrors: {
    type: "switch",
    title: "Notify Repeated Server Errors",
    description: "Warn after repeated 5xx responses on the same endpoint type.",
    default: false
  }
});

function header(headers, name) {
  const value = headers && headers[name];
  if (Array.isArray(value)) return value[0] || "";
  return typeof value === "string" ? value : "";
}

function endpointKey(path) {
  if (!settings.countByEndpoint) return "all";
  const parts = String(path || "").split("/").filter(Boolean).slice(0, 3);
  return "/" + parts.map((part) => /^[0-9]{6,}$/.test(part) ? ":id" : part).join("/");
}

function counts() {
  return phoenix.storage.get("counts", {});
}

function bump(key, field) {
  const all = counts();
  if (!all[key]) all[key] = { rateLimited: 0, serverErrors: 0 };
  all[key][field] = (all[key][field] || 0) + 1;
  phoenix.storage.set("counts", all);
  refreshStats();
  return all[key][field];
}

function refreshStats() {
  const all = counts();
  const keys = Object.keys(all).sort();
  const text = keys.length
    ? keys.map((key) => key + ": " + (all[key].rateLimited || 0) + " rate-limited, " + (all[key].serverErrors || 0) + " server errors").join("\n")
    : "No REST errors counted yet.";
  phoenix.ui.updateRow("stats", { description: text });
}

phoenix.ui.addRow({
  key: "stats",
  type: "text",
  label: "REST error counters",
  description: "No REST errors counted yet."
});
phoenix.ui.addRow({
  key: "reset",
  type: "button",
  label: "Reset Rate Limit Counters",
  description: "Clear local counters. Discord response data is never stored."
});
phoenix.on("ui:rate-limit-guard:reset", () => {
  phoenix.storage.set("counts", {});
  refreshStats();
  return null;
});


phoenix.notifications.onAction("mute-rate", () => {
  settings.notify = false;
  phoenix.notifications.success("Rate Limit Guard", "Rate-limit notifications muted.");
  return null;
});
phoenix.notifications.onAction("mute-errors", () => {
  settings.notifyErrors = false;
  phoenix.notifications.success("Rate Limit Guard", "Server-error notifications muted.");
  return null;
});

phoenix.discord.onResponse({}, (res) => {
  const key = endpointKey(res.path);
  if (res.status === 429) {
    const count = bump(key, "rateLimited");
    const body = res.json() || {};
    const retry = Number(body.retry_after || header(res.headers, "retry-after") || 0);
    const scope = body.global === true ? "global" : "endpoint";
    if (settings.notify) {
      phoenix.notifications.notify({
        title: "Discord rate limit",
        body: (body.global === true ? "Global" : "Endpoint") + " rate limit hit" +
          (retry > 0 ? "; retry after " + retry.toFixed(retry < 10 ? 2 : 0) + "s" : "") +
          " (" + count + " total for " + key + ").",
        severity: "warning",
        actions: [{ id: "mute-rate", label: "Mute Rate Alerts" }]
      });
    }
    phoenix.log("rate limit", scope, key, "count", count);
    return;
  }
  if (res.status >= 500 && res.status < 600) {
    const count = bump(key, "serverErrors");
    if (settings.notifyErrors && count >= 3) {
      phoenix.notifications.notify({
        title: "Discord server errors",
        body: key + " returned " + count + " server errors. Response bodies were not stored.",
        severity: "warning",
        actions: [{ id: "mute-errors", label: "Mute Error Alerts" }]
      });
    }
  }
});

refreshStats();
phoenix.log("rate limit guard ready");
