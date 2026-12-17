// Mention Filter: drops inbound message_create events carrying mass mentions.
// Inbound-only by design — nothing ever leaves the client.

function count(label) {
  const counts = phoenix.storage.get("counts", {});
  counts[label] = (counts[label] || 0) + 1;
  phoenix.storage.set("counts", counts);
  return counts[label];
}

phoenix.on("gateway:message_create", (msg) => {
  if (!msg || typeof msg.content !== "string") return null;
  const cfg = phoenix.getConfig();
  const content = msg.content;
  if (cfg.dropEveryone === true && content.indexOf("@everyone") !== -1) {
    const n = count("everyone");
    phoenix.log("dropped @everyone message #" + n);
    return { action: "drop" };
  }
  if (cfg.dropHere === true && content.indexOf("@here") !== -1) {
    const n = count("here");
    phoenix.log("dropped @here message #" + n);
    return { action: "drop" };
  }
  return null;
});

const counts = phoenix.storage.get("counts", {});
const total = Object.keys(counts).reduce((acc, k) => acc + counts[k], 0);
phoenix.log("mention filter ready, " + total + " dropped in history");
