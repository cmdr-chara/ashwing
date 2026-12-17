// Markdown Tables: Discord has no table syntax, so /table renders an
// aligned ASCII table inside a code block — readable on every client.
// Syntax: /table h1,h2 ; row1a,row1b ; row2a,row2b

function renderTable(rows) {
  const cols = Math.max(...rows.map((r) => r.length));
  const widths = [];
  for (let c = 0; c < cols; c++) {
    widths.push(Math.max(...rows.map((r) => (r[c] || "").length), 1));
  }
  const line = (cells) =>
    cells.map((cell, i) => " " + (cell || "").padEnd(widths[i]) + " ").join("│");
  const sep = widths.map((w) => "─".repeat(w + 2)).join("┼");
  const top = widths.map((w) => "─".repeat(w + 2)).join("┬");
  const bot = widths.map((w) => "─".repeat(w + 2)).join("┴");
  const out = [top, line(rows[0]), sep];
  for (let i = 1; i < rows.length; i++) out.push(line(rows[i]));
  out.push(bot);
  return out.join("\n");
}

phoenix.commands.register({
  name: "table",
  description: "ASCII table: /table h1,h2 ; r1c1,r1c2 ; r2c1,r2c2",
  options: [
    { name: "spec", type: "text", required: true, description: "comma columns, semicolon rows" },
  ],
  execute(args, ctx) {
    const input = String((ctx && ctx.options && ctx.options.spec) || args || "").trim();
    if (input.length === 0) return "Usage: /table h1,h2 ; r1c1,r1c2 ; r2c1,r2c2";
    const rows = input.split(";").map((row) => row.split(",").map((cell) => cell.trim())).filter((r) => r.length > 0 && r.some((c) => c.length > 0));
    if (rows.length === 0) return "No rows parsed.";
    const rendered = renderTable(rows);
    if (rendered.length > 1950) return "Table too wide/long for a message — fewer columns or rows.";
    return "```\n" + rendered + "\n```";
  },
});

phoenix.log("markdown-tables ready");
