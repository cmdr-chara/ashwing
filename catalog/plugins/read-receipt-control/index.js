// Read Receipt Control: outbound-only acknowledgement filtering.

function count(key) {
  const counts = phoenix.storage.get("counts", {});
  counts[key] = (counts[key] || 0) + 1;
  phoenix.storage.set("counts", counts);
}

phoenix.discord.onRequest({ method: "POST", pathSuffix: "/ack" }, (req) => {
  if (phoenix.getConfig().blockAcks !== true) return undefined;
  count("acks");
  phoenix.log("suppressed read receipt for " + req.path);
  return false;
});

phoenix.discord.onRequest({ method: "POST", pathIncludes: "/read-state/" }, (req) => {
  const cfg = phoenix.getConfig();
  if (cfg.blockAcks !== true || cfg.includeBulkAcks !== true) return undefined;
  count("bulk-acks");
  phoenix.log("suppressed bulk read receipt for " + req.path);
  return false;
});

phoenix.log("read receipt control ready");
