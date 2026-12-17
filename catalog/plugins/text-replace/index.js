// Text Replace: user-defined substitution rules for both message
// directions — the Phoenix port of Vencord's TextReplace. Rule syntax is
// one per line:
//   /pattern/flags=replacement   regex, flags optional (g implied)
//   plain text=replacement       literal, case-sensitive
// Empty replacement deletes the match. Invalid lines are skipped with a
// log line at load, never at hook time.

function parseRules(raw) {
  const rules = [];
  for (const line of String(raw || "").split("\n")) {
    const trimmed = line.trim();
    if (trimmed.length === 0) continue;
    const eq = trimmed.indexOf("=");
    if (eq <= 0) continue;
    const lhs = trimmed.slice(0, eq);
    const rhs = trimmed.slice(eq + 1);
    if (lhs.startsWith("/")) {
      const lastSlash = lhs.lastIndexOf("/");
      if (lastSlash <= 0) {
        phoenix.log("text-replace: skipping bad regex rule: " + lhs);
        continue;
      }
      const pattern = lhs.slice(1, lastSlash);
      let flags = lhs.slice(lastSlash + 1);
      if (!flags.includes("g")) flags += "g";
      try {
        rules.push({ re: new RegExp(pattern, flags), replacement: rhs });
      } catch (err) {
        phoenix.log("text-replace: invalid regex " + lhs + ": " + err);
      }
    } else {
      rules.push({ literal: lhs, replacement: rhs });
    }
  }
  return rules;
}

function apply(rules, text) {
  let out = text;
  let changed = false;
  for (const rule of rules) {
    let next;
    if (rule.re) {
      next = out.replace(rule.re, rule.replacement);
    } else {
      next = out.split(rule.literal).join(rule.replacement);
    }
    if (next !== out) changed = true;
    out = next;
  }
  return changed ? out : undefined;
}

function outbound(text) {
  const rules = parseRules(phoenix.getConfig().outboundRules);
  if (rules.length === 0) return undefined;
  return apply(rules, text);
}

phoenix.messages.onSend((text) => outbound(text));

phoenix.messages.onEdit((text) => {
  if (phoenix.getConfig().applyToEdits === false) return undefined;
  return outbound(text);
});

function inbound(msg) {
  const rules = parseRules(phoenix.getConfig().inboundRules);
  if (rules.length === 0) return undefined;
  if (!msg || typeof msg.content !== "string") return undefined;
  const next = apply(rules, msg.content);
  if (next === undefined) return undefined;
  msg.content = next;
  return msg;
}

phoenix.messages.beforeCreate((msg) => inbound(msg));
phoenix.messages.beforeUpdate((msg) => inbound(msg));

phoenix.log("text replace ready");
