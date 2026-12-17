// Tone Indicators: look up and append tone tags (/s, /j, /gen…), the
// accessibility convention for conveying tone in text.

const TAGS = {
  j: "joking", hj: "half-joking", s: "sarcastic", srs: "serious",
  gen: "genuine / genuine question", genq: "genuine question",
  lh: "lighthearted", ij: "inside joke", ref: "reference",
  t: "teasing", nm: "not mad", nsrs: "not serious",
  pos: "positive connotation", neg: "negative connotation", neu: "neutral",
  p: "platonic", r: "romantic", a: "alterous",
  c: "copypasta", f: "fake", q: "quote", l: "lyrics",
  hyp: "hyperbole", ex: "exaggeration", cb: "clickbait",
  nay: "answering no", yay: "answering yes",
  nvp: "not vent-posting", vp: "vent-post",
  ot: "off-topic", th: "thread", ic: "in character",
  x: "correcting a typo", nx: "no correction",
};

phoenix.commands.register({
  name: "tone",
  description: "Explain tone indicators: /tone or /tone s",
  options: [{ name: "tag", type: "text", required: false, description: "Tag to explain (e.g. s, hj, gen)." }],
  execute(args, ctx) {
    const input = String((ctx && ctx.options && ctx.options.tag) || args || "").trim().toLowerCase().replace(/^\//, "");
    if (input.length === 0) {
      const list = Object.entries(TAGS).map(([t, meaning]) => "/" + t + " = " + meaning).join("\n");
      return "Tone indicators:\n" + list;
    }
    if (TAGS[input]) return "/" + input + " means: " + TAGS[input];
    const similar = Object.keys(TAGS).filter((t) => t.startsWith(input[0])).map((t) => "/" + t);
    return "Unknown tag /" + input + (similar.length > 0 ? " — try: " + similar.join(" ") : " — /tone for the full list");
  },
});

phoenix.commands.register({
  name: "tonify",
  description: "Append a tone indicator to text: /tonify yeah sure | s",
  options: [
    { name: "spec", type: "text", required: true, description: "text | tag" },
  ],
  execute(args, ctx) {
    const input = String((ctx && ctx.options && ctx.options.spec) || args || "");
    const parts = input.split("|").map((s) => s.trim());
    if (parts.length !== 2 || parts[0].length === 0) return "Usage: /tonify your text | tag";
    const tag = parts[1].replace(/^\//, "");
    return parts[0] + " /" + tag;
  },
});

phoenix.log("tone-indicators ready");
