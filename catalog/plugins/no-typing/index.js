// No Typing Indicator: drops the client's own outbound typing
// notifications so other users never see "typing…" for you.
// Suppression only — no automated actions are performed.

const settings = phoenix.settings;

function isEnabled() {
  const v = settings.get("enabled");
  return v === undefined ? true : v === true;
}

phoenix.discord.onRequest(
  { method: "POST", pathSuffix: "/typing" },
  () => {
    if (!isEnabled()) return undefined;
    // Dropping the outbound request hides the indicator; the server never
    // sees it, so nothing reaches other clients. A synthetic 204 keeps the
    // client's request machinery satisfied when supported.
    return { response: { status: 204, body: "" } };
  }
);

phoenix.log("no-typing ready");
