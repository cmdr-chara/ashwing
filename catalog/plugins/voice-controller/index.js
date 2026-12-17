const cfg = phoenix.getConfig();

phoenix.gateway.onSend(4, (state) => {
  if (cfg.dropUpdates === true) return false;
  if (!state || typeof state !== "object") return;
  if (cfg.forceMute === true) state.self_mute = true;
  if (cfg.forceDeafen === true) state.self_deaf = true;
  if (cfg.disableVideo === true) state.self_video = false;
});

phoenix.log("voice controller ready");
