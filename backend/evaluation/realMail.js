// evaluation/realMail.js
// False alarms on REAL legitimate mail: the SpamAssassin public corpus (20030228 easy_ham, easy_ham_2, hard_ham).
// The mail itself is not part of this project, since its copyright stays with the senders. To repeat the check:
//   1. download the three .tar.bz2 files from https://spamassassin.apache.org/old/publiccorpus/
//   2. python -I evaluation/parse_mail.py <folder> mail.json
//   3. node evaluation/realMail.js mail.json
// Rules + Naive Bayes only: no model call and no VirusTotal. easy_ham is development mail, the other two are test mail.

const fs = require("fs");
const path = require("path");
const { analyzeEmail } = require("../src/analysis/pipeline");
const { wilson } = require("./evaluate");

async function run(file) {
  const mail = JSON.parse(fs.readFileSync(file, "utf-8"));
  const groups = {};
  for (const e of mail) {
    const r = await analyzeEmail(e, { useIntel: false, useLLM: false });
    for (const name of [e.src, e.src === "sa-easy_ham" ? "development" : "test", "all"]) {
      const g = (groups[name] = groups[name] || { n: 0, rules: 0, rules_nb: 0, nb_phishing_like: 0, injection_rule: 0 });
      g.n++;
      if (r.rule_score >= 40) g.rules++;
      if (r.ml_score >= 40) g.rules_nb++;
      if (r.ml.ml_label === "phishing-like") g.nb_phishing_like++;
      if (r.indicators.some(i => i.title === "Instructions to the AI filter")) g.injection_rule++;
    }
  }
  for (const g of Object.values(groups)) g.rules_nb_ci95 = wilson(g.rules_nb, g.n).map(x => Number(x.toFixed(4)));
  console.table(groups);
  fs.writeFileSync(path.join(__dirname, "results/real_mail.json"), JSON.stringify(groups, null, 2) + "\n");
}

run(process.argv[2]).catch(e => { console.error(e); process.exit(1); });
