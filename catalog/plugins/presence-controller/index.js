const cfg = phoenix.getConfig();

phoenix.gateway.onSend(3, (presence) => {
  if (cfg.dropPresence === true) return false;
  if (!presence || typeof presence !== "object") return;
  if (cfg.mode && cfg.mode !== "unchanged") {
    presence.status = cfg.mode;
  }
  if (cfg.stripActivities === true) {
    presence.activities = [];
  }
});

phoenix.log("presence controller ready");
