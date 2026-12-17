// Analytics Blocker: outbound-only request filtering. Authentication and
// OAuth requests are already excluded by the runtime before plugins see them.

function count(key) {
  if (phoenix.getConfig().countBlocked === false) return;
  const counts = phoenix.storage.get("counts", {});
  counts[key] = (counts[key] || 0) + 1;
  phoenix.storage.set("counts", counts);
}

function blockWhen(enabled, key) {
  if (!enabled) return undefined;
  count(key);
  return false;
}

phoenix.discord.onRequest({ method: "POST", pathSuffix: "/science" }, () => {
  return blockWhen(phoenix.getConfig().blockScience !== false, "science");
});

phoenix.discord.onRequest({ method: "POST", pathSuffix: "/track" }, () => {
  return blockWhen(phoenix.getConfig().blockTrack !== false, "track");
});

phoenix.discord.onRequest({ method: "POST", pathIncludes: "/metrics" }, () => {
  return blockWhen(phoenix.getConfig().blockMetrics !== false, "metrics");
});

phoenix.log("analytics blocker ready");
