// Timezones: local time conversion using the host's Intl tz database.
// No network, no account data.

function inZone(date, zone) {
  try {
    return new Intl.DateTimeFormat("en-GB", {
      timeZone: zone,
      hour: "2-digit",
      minute: "2-digit",
      weekday: "short",
      day: "numeric",
      month: "short",
    }).format(date);
  } catch (err) {
    return null;
  }
}

function zonedParts(date, zone) {
  const parts = new Intl.DateTimeFormat("en-GB", {
    timeZone: zone,
    year: "numeric", month: "2-digit", day: "2-digit",
    hour: "2-digit", minute: "2-digit", second: "2-digit",
    hour12: false,
  }).formatToParts(date);
  const map = {};
  for (const p of parts) map[p.type] = p.value;
  return map;
}

function offsetMs(date, zone) {
  const parts = zonedParts(date, zone);
  const asUtc = Date.UTC(
    +parts.year, +parts.month - 1, +parts.day,
    +parts.hour % 24, +parts.minute, +parts.second
  );
  return asUtc - Math.floor(date.getTime() / 1000) * 1000;
}

phoenix.commands.register({
  name: "time",
  description: "Current time in your zones or one you name: /time [zone]",
  options: [{ name: "zone", type: "text", required: false, description: "IANA zone like Europe/Rome" }],
  execute(args, ctx) {
    const input = String((ctx && ctx.options && ctx.options.zone) || args || "").trim();
    const now = new Date();
    if (input.length > 0) {
      const zone = input === "utc" ? "UTC" : input;
      const formatted = inZone(now, zone);
      if (!formatted) return "Unknown zone '" + input + "' — use IANA names like Europe/Rome, Asia/Tokyo";
      return zone + ": " + formatted;
    }
    const zones = String(phoenix.getConfig().favoriteZones || "UTC").split(",").map((z) => z.trim()).filter(Boolean);
    return zones.map((z) => {
      const formatted = inZone(now, z);
      return formatted ? z + ": " + formatted : null;
    }).filter(Boolean).join("\n");
  },
});

phoenix.commands.register({
  name: "tzconvert",
  description: "Convert a time across zones: /tzconvert 18:30 Europe/Rome America/New_York",
  options: [
    { name: "spec", type: "text", required: true, description: "HH:MM <from-zone> <to-zone>" },
  ],
  execute(args, ctx) {
    const input = String((ctx && ctx.options && ctx.options.spec) || args || "").trim();
    const m = input.match(/^(\d{1,2})[:.](\d{2})\s+(\S+)\s+(\S+)$/);
    if (!m) return "Usage: /tzconvert 18:30 Europe/Rome America/New_York";
    const [, hh, mm, from, to] = m;
    if (inZone(new Date(), from) === null) return "Unknown zone: " + from;
    if (inZone(new Date(), to) === null) return "Unknown zone: " + to;
    // Build today's date at hh:mm in the source zone.
    const now = new Date();
    const parts = zonedParts(now, from);
    const probeUtc = Date.UTC(+parts.year, +parts.month - 1, +parts.day, +hh, +mm, 0);
    const probe = new Date(probeUtc - offsetMs(new Date(probeUtc), from));
    // Correct once more in case of DST boundary.
    const fixed = new Date(probeUtc - offsetMs(probe, from));
    return hh.padStart(2, "0") + ":" + mm + " in " + from + " = " + inZone(fixed, to) + " in " + to;
  },
});

phoenix.log("timezones ready");
