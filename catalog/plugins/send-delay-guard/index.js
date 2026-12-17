// Send Delay Guard: local rate limiting for accidental repeated sends.

function state() {
  return phoenix.storage.get("channels", {});
}

function save(value) {
  phoenix.storage.set("channels", value);
}

phoenix.messages.onSend((text, ctx) => {
  const cfg = phoenix.getConfig();
  const channelId = ctx.channelId || "unknown";
  const now = Date.now();
  const channels = state();
  const last = channels[channelId] || {};
  const minimumMs = Math.max(0, Number(cfg.minimumSeconds) || 0) * 1000;
  const duplicateMs = Math.max(0, Number(cfg.duplicateSeconds) || 0) * 1000;
  if (minimumMs && last.at && now - last.at < minimumMs) {
    ctx.reply("Send Delay Guard: wait " + Math.ceil((minimumMs - (now - last.at)) / 1000) + "s before sending here again.");
    return false;
  }
  if (duplicateMs && last.text === text && last.at && now - last.at < duplicateMs) {
    ctx.reply("Send Delay Guard: duplicate message blocked.");
    return false;
  }
  channels[channelId] = { at: now, text: String(text) };
  save(channels);
  return undefined;
});

phoenix.log("send delay guard ready");
