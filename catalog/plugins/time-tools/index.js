// Time Tools: local command transforms, no network access.

function snowflakeTime(id) {
  if (!/^\d{5,25}$/.test(id)) return null;
  try {
    return Number(((BigInt(id) >> 22n) + 1420070400000n) / 1000n);
  } catch (_) {
    return null;
  }
}

phoenix.commands.register({
  name: "timestamp",
  description: "Insert a Discord timestamp for now or a unix time",
  options: [{ name: "unix", type: "integer", required: false, description: "Unix seconds; defaults to now" }],
  execute(args, ctx) {
    const unix = ctx.options.unix !== undefined ? Number(ctx.options.unix) : Math.floor(Date.now() / 1000);
    return "<t:" + unix + ":f>";
  }
});

phoenix.commands.register({
  name: "snowflake",
  description: "Show when a Discord snowflake was created",
  options: [{ name: "id", type: "text", required: true, description: "User, channel, message or guild snowflake" }],
  execute(args, ctx) {
    const unix = snowflakeTime(String(ctx.options.id));
    if (!unix) {
      ctx.reply("Time Tools: invalid snowflake.");
      return false;
    }
    ctx.reply("Snowflake created at <t:" + unix + ":f> (" + new Date(unix * 1000).toISOString() + ")");
    return false;
  }
});

phoenix.log("time tools ready");
