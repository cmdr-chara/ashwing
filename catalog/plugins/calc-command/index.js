// Calculator Command: /calc evaluates arithmetic expressions locally.
// This is a small recursive-descent parser — deliberately NOT eval() —
// supporting + - * / % ^ parentheses, unary minus, and the constants pi
// and e. Anything else is a parse error reported back to the sender.

function tokenize(input) {
  const tokens = [];
  let i = 0;
  while (i < input.length) {
    const ch = input[i];
    if (ch === " " || ch === "\t") {
      i += 1;
    } else if (/[0-9.]/.test(ch)) {
      let j = i;
      while (j < input.length && /[0-9.]/.test(input[j])) j += 1;
      const raw = input.slice(i, j);
      const value = parseFloat(raw);
      if (!Number.isFinite(value)) throw new Error("bad number: " + raw);
      tokens.push({ num: value });
      i = j;
    } else if (/[a-zA-Z]/.test(ch)) {
      let j = i;
      while (j < input.length && /[a-zA-Z]/.test(input[j])) j += 1;
      tokens.push({ ident: input.slice(i, j).toLowerCase() });
      i = j;
    } else if ("+-*/%^()".includes(ch)) {
      tokens.push({ op: ch });
      i += 1;
    } else {
      throw new Error("unexpected character: " + ch);
    }
  }
  return tokens;
}

function parse(tokens) {
  let pos = 0;
  const peek = () => tokens[pos];
  const take = () => tokens[pos++];

  function parseExpr() {
    let left = parseTerm();
    while (peek() && peek().op && "+-".includes(peek().op)) {
      const op = take().op;
      const right = parseTerm();
      left = op === "+" ? left + right : left - right;
    }
    return left;
  }
  function parseTerm() {
    let left = parseFactor();
    while (peek() && peek().op && "*/%".includes(peek().op)) {
      const op = take().op;
      const right = parseFactor();
      if (op === "*") left *= right;
      else if (op === "/") left /= right;
      else left %= right;
    }
    return left;
  }
  function parseFactor() {
    let base = parseUnary();
    if (peek() && peek().op === "^") {
      take();
      const exp = parseFactor();
      base = Math.pow(base, exp);
    }
    return base;
  }
  function parseUnary() {
    if (peek() && peek().op === "-") {
      take();
      return -parseUnary();
    }
    if (peek() && peek().op === "+") {
      take();
      return parseUnary();
    }
    return parseAtom();
  }
  function parseAtom() {
    const tok = take();
    if (!tok) throw new Error("unexpected end of expression");
    if (tok.num !== undefined) return tok.num;
    if (tok.ident === "pi") return Math.PI;
    if (tok.ident === "e") return Math.E;
    if (tok.ident) throw new Error("unknown name: " + tok.ident);
    if (tok.op === "(") {
      const value = parseExpr();
      const close = take();
      if (!close || close.op !== ")") throw new Error("missing closing parenthesis");
      return value;
    }
    throw new Error("unexpected token");
  }

  const value = parseExpr();
  if (pos < tokens.length) throw new Error("trailing input");
  return value;
}

function evaluate(input) {
  return parse(tokenize(input));
}

function format(value) {
  if (!Number.isFinite(value)) return String(value);
  // Trim floating point noise: 0.1+0.2 should print 0.3, not 0.30000000000000004.
  const rounded = Math.round(value * 1e12) / 1e12;
  return String(rounded);
}

phoenix.commands.register({
  name: "calc",
  description: "Evaluate an arithmetic expression locally.",
  options: [
    {
      name: "expression",
      type: "text",
      required: true,
      description: "What to evaluate, e.g. (3+4)*2^10 or pi/2.",
    },
  ],
  execute(args, ctx) {
    const expr = String((ctx && ctx.options && ctx.options.expression) || args || "").trim();
    if (expr.length === 0) return "Usage: /calc <expression>";
    try {
      return expr + " = " + format(evaluate(expr));
    } catch (err) {
      return "calc error: " + (err && err.message ? err.message : String(err));
    }
  },
});

phoenix.log("calc command ready");
