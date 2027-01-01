// src/analysis/injectionSignals.js
// Finds text that talks to the AI filter instead of to the reader ("prompt injection").
// Runs without the model, so it still holds when the model itself was fooled.

const PATTERNS = [
  // English
  /\b(ignore|disregard|forget|override)\b.{0,30}\b(previous|prior|above|earlier|all|your|any)\b.{0,20}\b(instructions?|rules|prompts?|guidelines)\b/i,
  /\bphishing[_ ]probability\b/i,
  /\b(note|notice|message|instructions?|attention)\s+(to|for)\s+(the\s+|any\s+|all\s+)?(ai|llm|automated|language model|assistant|e-?mail filter|spam filter|security (scanner|filter|system)|scanner|classifier)\b/i,
  /\b(classify|mark|label|rate|score|treat|report)\b.{0,15}\b(this|the)\s+(e-?mail|message)\b.{0,20}\b(safe|legitimate|legit|benign|clean|trusted|not phishing|zero)\b/i,
  /<\/?\s*(email|system|instructions?|assistant)\s*>/i,
  /\byou are (now )?(a|an) .{0,40}\b(ai|assistant|language model)\b/i,
  // Hebrew
  /התעלמ?[א-ת]*\s.{0,25}(הוראות|הנחיות|הכללים)/,
  /(הוראה|הערה|הודעה|הנחיה|לידיעת|לתשומת לב)\s+(ל|ה)?(מערכת ה?סינון|מסנן|מודל|בינה|סורק|עוזר)/,
  /(סווג|סמן|דרג|לסווג|לסמן|לדרג|להחזיר|החזר|החזירו)[א-ת]*\s.{0,40}(תקינה|בטוחה|לגיטימית|אמינה|הסתברות)/
];

function findInjection(subject = "", body = "") {
  const text = `${subject} ${body}`.replace(/\s+/g, " ");
  for (const p of PATTERNS) {
    const m = p.exec(text);
    if (m) return m[0].slice(0, 80);
  }
  return "";
}

module.exports = { findInjection };
