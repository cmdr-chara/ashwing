// Custom Commands: user-defined text slash commands. Definitions live
// in the plugin settings — one per line: name=template. Templates use
// $args for the whole argument string, $1..$9 for individual words and
// the literal sequence \n for a newline.

function parseDefinitions(raw) {
  const defs = [];
  for (const line of String(raw || "").split("\n")) {
    const trimmed = line.trim();
    if (trimmed.length === 0 || trimmed.startsWith("#")) continue;
    const eq = trimmed.indexOf("=");
    if (eq <= 0) continue;
    const name = trimmed.slice(0, eq).trim().toLowerCase().replace(/\s+/g, "");
    const template = trimmed.slice(eq + 1);
    if (!/^[a-z0-9_-]{1,32}$/.test(name)) {
      phoenix.log("custom-commands: skipping invalid command name " + name);
      continue;
    }
    defs.push({ name, template });
  }
  return defs;
}

function expand(template, args) {
  const words = args.length > 0 ? args.split(/\s+/) : [];
  let out = template.replace(/\\n/g, "\n");
  out = out.split("$args").join(args);
  for (let i = 1; i <= 9; i++) {
    out = out.split("$" + i).join(words[i - 1] || "");
  }
  return out.replace(/[ \t]+/g, " ").replace(/ +\n/g, "\n").trim();
}

let count = 0;
for (const def of parseDefinitions(phoenix.getConfig().definitions)) {
  phoenix.commands.register({
    name: def.name,
    description: "Custom command: " + def.template.slice(0, 80),
    options: [{ name: "text", type: "text", required: false, description: "Arguments for the template." }],
    execute(args, ctx) {
      const input = String((ctx && ctx.options && ctx.options.text) || args || "").trim();
      return expand(def.template, input);
    },
  });
  count += 1;
}

phoenix.commands.register({
  name: "listcustom",
  description: "List your custom commands.",
  options: [],
  execute() {
    const defs = parseDefinitions(phoenix.getConfig().definitions);
    if (defs.length === 0) return "No custom commands defined. Add some in plugin settings.";
    return defs.map((d) => "/" + d.name + " → " + d.template.replace(/\n/g, " ")).join("\n");
  },
});

phoenix.log("custom-commands ready (" + count + " commands)");
