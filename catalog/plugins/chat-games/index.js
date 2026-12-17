// Chat Games: local single-player games via slash commands. State is
// per-channel in memory; lifetime scores persist in storage. Nothing
// leaves the client.

const WORDS = [
  "phoenix", "quantum", "jazz", "pixel", "wizard", "crypt", "galaxy",
  "oxygen", "rhythm", "zephyr", "puzzle", "vortex", "sphinx", "nexus",
  "lymph", "fjord", "glyph", "buzz", "jinx", "quartz",
];
const RACE_SENTENCES = [
  "the quick brown fox jumps over the lazy dog",
  "pack my box with five dozen liquor jugs",
  "how vexingly quick daft zebras jump",
  "sphinx of black quartz judge my vow",
  "the five boxing wizards jump quickly",
];
const HANGMAN = ["😊", "🙂", "😐", "😟", "😧", "😵", "💀"];

const games = new Map(); // channelId|userId -> game state
function key(ctx) {
  return String((ctx && ctx.channelId) || "dm") + "|" + String((ctx && ctx.currentUserId) || "me");
}

function scores() {
  return phoenix.storage.get("scores") || { hangmanWins: 0, hangmanLosses: 0, bestWpm: 0 };
}
function saveScores(s) {
  phoenix.storage.set("scores", s);
}

function renderHangman(g) {
  const shown = g.word.split("").map((ch) => (g.guessed.has(ch) ? ch : "_")).join(" ");
  return (
    HANGMAN[Math.min(g.fails, HANGMAN.length - 1)] + " `" + shown + "`" +
    "  wrong: [" + [...g.wrong].join(" ") + "]  (" + (6 - g.fails) + " left)"
  );
}

phoenix.commands.register({
  name: "hangman",
  description: "Hangman: /hangman start or /hangman <letter>",
  options: [{ name: "arg", type: "text", required: false, description: "start | letter | giveup" }],
  execute(args, ctx) {
    const input = String((ctx && ctx.options && ctx.options.arg) || args || "").trim().toLowerCase();
    const k = key(ctx);
    if (input === "start" || (input === "" && !games.has(k))) {
      const word = WORDS[Math.floor(Math.random() * WORDS.length)];
      const g = { word, guessed: new Set(), wrong: new Set(), fails: 0 };
      games.set(k, g);
      return "Hangman started — guess with /hangman <letter>\n" + renderHangman(g);
    }
    const g = games.get(k);
    if (!g) return "No game running — /hangman start";
    if (input === "giveup") {
      games.delete(k);
      const s = scores(); s.hangmanLosses += 1; saveScores(s);
      return "The word was **" + g.word + "**.";
    }
    if (!/^[a-z]$/.test(input)) return "Guess one letter, or /hangman giveup";
    if (g.guessed.has(input) || g.wrong.has(input)) return "Already tried '" + input + "'.\n" + renderHangman(g);
    if (g.word.includes(input)) {
      g.guessed.add(input);
      if (g.word.split("").every((ch) => g.guessed.has(ch))) {
        games.delete(k);
        const s = scores(); s.hangmanWins += 1; saveScores(s);
        return "🎉 **" + g.word + "** — you win! (" + s.hangmanWins + "W/" + s.hangmanLosses + "L lifetime)";
      }
    } else {
      g.wrong.add(input);
      g.fails += 1;
      if (g.fails >= 6) {
        games.delete(k);
        const s = scores(); s.hangmanLosses += 1; saveScores(s);
        return "💀 dead — the word was **" + g.word + "**.";
      }
    }
    return renderHangman(g);
  },
});

phoenix.commands.register({
  name: "typerace",
  description: "Typing test: /typerace start, then /typerace <the sentence exactly>",
  options: [{ name: "text", type: "text", required: false, description: "start | the sentence" }],
  execute(args, ctx) {
    const input = String((ctx && ctx.options && ctx.options.text) || args || "").trim();
    const k = key(ctx) + ":race";
    if (input === "start" || input === "") {
      const sentence = RACE_SENTENCES[Math.floor(Math.random() * RACE_SENTENCES.length)];
      games.set(k, { sentence, started: Date.now() });
      return "Type this exactly, as fast as you can, with /typerace:\n`" + sentence + "`";
    }
    const race = games.get(k);
    if (!race) return "No race running — /typerace start";
    const elapsed = (Date.now() - race.started) / 1000;
    games.delete(k);
    if (input !== race.sentence) {
      const diff = input.length - race.sentence.length;
      return "Not exact (" + (diff >= 0 ? "+" : "") + diff + " chars). Race over — /typerace start to retry.";
    }
    const wpm = Math.round((race.sentence.split(" ").length / elapsed) * 60);
    const s = scores();
    const best = Math.max(s.bestWpm, wpm);
    s.bestWpm = best;
    saveScores(s);
    return "⏱ " + elapsed.toFixed(1) + "s — **" + wpm + " WPM**" + (wpm >= best ? " (new best!)" : " (best " + best + ")");
  },
});

phoenix.commands.register({
  name: "guess",
  description: "Number guessing: /guess start then /guess 42",
  options: [{ name: "arg", type: "text", required: false, description: "start | number" }],
  execute(args, ctx) {
    const input = String((ctx && ctx.options && ctx.options.arg) || args || "").trim().toLowerCase();
    const k = key(ctx) + ":guess";
    if (input === "start" || (input === "" && !games.has(k))) {
      games.set(k, { target: 1 + Math.floor(Math.random() * 100), tries: 0 });
      return "I'm thinking of a number 1-100 — /guess <n>";
    }
    const g = games.get(k);
    if (!g) return "No game — /guess start";
    const n = parseInt(input, 10);
    if (Number.isNaN(n)) return "Guess a number.";
    g.tries += 1;
    if (n === g.target) {
      games.delete(k);
      return "🎯 " + n + " in " + g.tries + " tries!";
    }
    return (n < g.target ? "📈 higher" : "📉 lower") + " (try " + g.tries + ")";
  },
});

phoenix.log("chat-games ready");
