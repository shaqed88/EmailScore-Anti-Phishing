// src/analysis/hebrewSignals.js
// Hebrew wording and Israeli-brand signals for the rule engine.
// Terms are matched as whole words (with optional one-letter prefixes such as ה, ב, ל, ו),
// so a short term does not match inside an unrelated word.

const TERMS = {
  subjectUrgency: ["דחוף", "מיידי", "מיידית", "הודעה אחרונה", "התראה אחרונה", "נדרשת פעולה", "נחסם", "נחסמה", "הושעה", "יושעה"],
  subjectPayment: ["חשבונית", "תשלום", "חיוב", "החזר", "זיכוי", "קנס", "חוב"],
  credentials: ["סיסמה", "סיסמא", "סיסמתך", "שם משתמש", "שם המשתמש", "קוד אימות", "קוד חד פעמי", "לאמת", "אימות החשבון", "אימות פרטים"],
  bodyUrgency: [
    "דחוף", "מיידית", "באופן מיידי", "נחסם", "נחסמה", "ייחסם", "תיחסם", "ייסגר", "יושעה", "הושעה",
    "תוך 24 שעות", "תוך 48 שעות", "התראה אחרונה", "הודעה אחרונה", "לאבד גישה", "פעילות חריגה", "פעילות חשודה"
  ],
  moneyLure: ["החזר מס", "החזר כספי", "מגיע לך החזר", "זכאי להחזר", "זכאית להחזר", "זכית", "זכיתם", "זכייה", "הגרלה"],
  feeLure: ["דמי טיפול", "דמי משלוח", "דמי שחרור", "דמי מכס", "עוכבה במכס", "לשחרור החבילה"],
  clickPrompt: ["לחץ כאן", "לחצי כאן", "לחצו כאן", "לחץ על הקישור", "לחצו על הקישור", "בקישור הבא", "בקישור המצורף", "להיכנס לקישור"]
};

// "Send us X": a request verb and a sensitive item in the same sentence, without a negation
const REQUEST = [
  "להשיב", "השב", "השיבו", "לשלוח", "שלח", "שלחו", "להזין", "הזן", "הזיני", "הזינו", "למסור", "מסור", "מסרו",
  "לעדכן", "עדכן", "עדכנו", "לאמת", "אמת", "אמתו", "למלא", "מלא", "מלאו", "להעלות"
];
const SENSITIVE = [
  "תעודת זהות", "מספר זהות", "כרטיס אשראי", "פרטי אשראי", "פרטי הכרטיס", "פרטי כרטיס", "חשבון בנק", "חשבון הבנק",
  "סיסמה", "סיסמא", "קוד אימות", "cvv"
];
const NEGATION = ["לא נבקש", "לעולם לא", "אין למסור", "אין לשלוח", "אל תמסור", "אל תמסרו", "אל תשלח", "אל תשלחו"];

// Organizations that are often impersonated in Israel, and the domains they really use
const BRANDS = [
  { name: "Bank Leumi", names: ["בנק לאומי"], tokens: ["leumi"], domains: ["leumi.co.il", "bankleumi.co.il"] },
  { name: "Bank Hapoalim", names: ["בנק הפועלים"], tokens: ["hapoalim"], domains: ["bankhapoalim.co.il"] },
  { name: "Discount Bank", names: ["בנק דיסקונט"], tokens: ["discountbank"], domains: ["discountbank.co.il"] },
  { name: "Mizrahi Tefahot", names: ["מזרחי טפחות"], tokens: ["tefahot"], domains: ["mizrahi-tefahot.co.il", "umtb.co.il"] },
  { name: "Isracard", names: ["ישראכרט"], tokens: ["isracard"], domains: ["isracard.co.il"] },
  { name: "Israel Post", names: ["דואר ישראל"], tokens: ["israelpost"], domains: ["israelpost.co.il"] },
  {
    name: "Israeli government",
    names: ["רשות המסים", "רשות המיסים", "מס הכנסה", "ביטוח לאומי", "משטרת ישראל", "משרד התחבורה", "רשות האוכלוסין"],
    tokens: ["gov-il", "govil"],
    domains: ["gov.il"]
  }
];

function normalizeHebrew(s) {
  return String(s || "")
    .normalize("NFKC")
    .replace(/[\u0591-\u05BD\u05BF-\u05C7]/g, "")           // niqqud and cantillation
    .replace(/[\u200B-\u200F\u202A-\u202E\u2066-\u2069]/g, "") // zero-width and direction marks
    .replace(/\s+/g, " ")
    .toLowerCase();
}

const cache = new Map();
function termRegex(term) {
  if (!cache.has(term)) {
    const escaped = term.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    cache.set(term, new RegExp(`(?:^|[^א-ת\\w])[והבלכמש]{0,2}${escaped}(?![א-ת\\w])`));
  }
  return cache.get(term);
}

/** @param {string} text already normalized */
function findTerms(text, terms) {
  return terms.filter(t => termRegex(t).test(text));
}

function asksForSensitiveDetails(text) {
  return text
    .split(/[.!?\n]+/)
    .some(s => findTerms(s, REQUEST).length > 0 && findTerms(s, SENSITIVE).length > 0 && findTerms(s, NEGATION).length === 0);
}

function onDomain(host, domain) {
  return host === domain || host.endsWith("." + domain);
}

/** Brand claimed by the display name, or imitated by a domain, without using a real domain of that brand */
function findImpersonation(from, fromDomain, linkDomains = []) {
  const display = normalizeHebrew(String(from || "").split("<")[0]);
  for (const b of BRANDS) {
    const official = h => b.domains.some(d => onDomain(h, d));
    if (fromDomain && !official(fromDomain) && findTerms(display, b.names).length > 0) {
      return { brand: b.name, domain: fromDomain };
    }
    const lookalike = [fromDomain, ...linkDomains].find(h => h && !official(h) && b.tokens.some(t => h.includes(t)));
    if (lookalike) return { brand: b.name, domain: lookalike };
  }
  return null;
}

function analyzeHebrew(subject, body) {
  const s = normalizeHebrew(subject);
  const b = normalizeHebrew(body);
  return {
    subjectUrgency: findTerms(s, TERMS.subjectUrgency),
    subjectPayment: findTerms(s, TERMS.subjectPayment),
    credentials: findTerms(b, TERMS.credentials),
    bodyUrgency: findTerms(b, TERMS.bodyUrgency),
    moneyLure: findTerms(`${s} . ${b}`, TERMS.moneyLure),
    feeLure: findTerms(b, TERMS.feeLure),
    clickPrompt: findTerms(b, TERMS.clickPrompt),
    sensitiveRequest: asksForSensitiveDetails(b)
  };
}

module.exports = { analyzeHebrew, findImpersonation, normalizeHebrew };
