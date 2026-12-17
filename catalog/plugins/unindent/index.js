// Unindent: outbound-only whitespace normalization — the Phoenix port of
// Vencord's Unindent. Markdown renders any line starting with four spaces
// or a tab as a code block, which is almost never intended when the whole
// message is uniformly indented (paste artifacts, composed-in-editor
// text). This strips the indentation shared by every line, preserving
// relative structure, and skips fenced code blocks where indentation is
// meaningful.

function splitSegments(text, keepFences) {
  // Returns [segment, isFence] pairs: when keepFences is on, lines inside
  // ``` fences form their own segments and are left untouched.
  if (!keepFences) return [[text, false]];
  const lines = text.split("\n");
  const segments = [];
  let current = [];
  let fenced = false;
  let flushingAsFence = false;
  const push = (isFence) => {
    if (current.length > 0) {
      segments.push([current.join("\n"), isFence]);
      current = [];
    }
  };
  for (const line of lines) {
    const isFenceLine = line.trimStart().startsWith("```");
    if (isFenceLine && !fenced) {
      // Opening fence: close the plain segment, start a fenced one with
      // the fence line inside it.
      push(false);
      fenced = true;
      flushingAsFence = true;
      current.push(line);
    } else if (isFenceLine && fenced) {
      // Closing fence: the marker belongs to the fenced segment, which
      // ends here — following lines start a fresh plain segment.
      current.push(line);
      push(true);
      fenced = false;
      flushingAsFence = false;
    } else {
      if (fenced !== flushingAsFence) {
        push(flushingAsFence);
        flushingAsFence = fenced;
      }
      current.push(line);
    }
  }
  push(flushingAsFence);
  return segments;
}

function unindentSegment(text) {
  const lines = text.split("\n");
  const nonEmpty = lines.filter((line) => line.trim().length > 0);
  if (nonEmpty.length === 0) return text;
  let common = null;
  for (const line of nonEmpty) {
    const match = line.match(/^[ \t]*/)[0];
    if (common === null) {
      common = match;
    } else {
      let i = 0;
      while (i < common.length && i < match.length && common[i] === match[i]) i += 1;
      common = common.slice(0, i);
    }
    if (common.length === 0) return text;
  }
  if (common.length === 0) return text;
  return lines.map((line) => (line.startsWith(common) ? line.slice(common.length) : line)).join("\n");
}

function unindent(text) {
  if (phoenix.getConfig().enabled === false) return undefined;
  // Only act when the message is actually indented somewhere; single-line
  // messages without leading whitespace are the common case.
  if (!/^[ \t]+\S/m.test(text)) return undefined;
  const keep = phoenix.getConfig().keepInsideCodeBlocks !== false;
  const segments = splitSegments(text, keep);
  let changed = false;
  const out = segments
    .map(([segment, isFence]) => {
      if (isFence) return segment;
      const next = unindentSegment(segment);
      if (next !== segment) changed = true;
      return next;
    })
    .join("\n");
  return changed ? out : undefined;
}

phoenix.messages.onSend((text) => unindent(text));
phoenix.messages.onEdit((text) => unindent(text));

phoenix.log("unindent ready");
