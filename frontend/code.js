/***********************
 * CONFIG
 ***********************/
var BACKEND_BASE_URL = "https://YOUR-NGROK-ADDRESS.ngrok-free.dev";
var BODY_SNIPPET_MAX_CHARS = 2000;
// The API token is a secret: it is stored in Script Properties under this name, never in the code
var API_TOKEN_PROPERTY = "API_TOKEN";

/***********************
 * MAIN ENTRY
 ***********************/
function buildAddOn(e) {
  var messageId = e.gmail && e.gmail.messageId;
  if (!messageId) {
    return [buildErrorCard_("Missing context", "No messageId").build()];
  }

  var message = GmailApp.getMessageById(messageId);

  var subject = message.getSubject() || "";
  var from = message.getFrom() || "";
  var senderEmail = extractEmail_(from);
  var replyTo = safeGetReplyTo_(message) || "";
  var date = safeGetDate_(message);

  var plainBody = message.getPlainBody() || "";
  var htmlBody = message.getBody() || "";
  var bodyText = plainBody || stripHtml_(htmlBody) || "";
  var bodySnippet = normalizeWhitespace_(bodyText).slice(0, BODY_SNIPPET_MAX_CHARS);

  var urls = normalizeUrls_(extractUrls_(plainBody, htmlBody));

  var attMeta = extractAttachmentsMeta_(message);
  var hasZip = attMeta.hasZip;
  var attachmentsMeta = attMeta.attachments;

  var payload = {
    subject: subject,
    from: from,
    replyTo: replyTo,
    date: date,
    bodySnippet: bodySnippet,
    urls: urls,
    attachments: attachmentsMeta,
    hasZip: hasZip,
    authenticationResults: safeGetHeader_(message, "Authentication-Results")
  };

  var result;
  try {
    result = callBackendScan_(payload);
  } catch (err) {
    return [buildErrorCard_("Backend error", String(err)).build()];
  }

  var card = CardService.newCardBuilder();
  card.addSection(buildVerdictSection_(result));
  if (result.email_auth) card.addSection(buildAuthSection_(result.email_auth));
  if (result.llm && result.llm.available) card.addSection(buildAiSection_(result.llm));
  card.addSection(buildIndicatorsSection_(result.indicators || []));

  // -------- BLACKLIST ACTIONS --------
  var buttons = CardService.newButtonSet();
  if (senderEmail) {
    buttons.addButton(actionButton_("Block sender", "blockSender", { email: senderEmail }));
    buttons.addButton(actionButton_("Unblock", "unblockSender", { email: senderEmail }));
  }
  buttons.addButton(actionButton_("Blacklist", "viewBlacklist", {}));
  card.addSection(CardService.newCardSection().addWidget(buttons));

  // -------- RECENT SCANS (last 3) --------
  try {
    var history = callBackendHistory_(3) || [];
    var hs = collapsedSection_("Recent scans");

    if (!history.length) {
      hs.addWidget(CardService.newTextParagraph().setText("No recent scans"));
    } else {
      history.forEach(function (h) {
        var v = h.verdict || "";
        var s = clamp100_(h.score);
        var when = timeAgo_(h.timestamp || "");
        var subj = (h.subject || "").trim();

        var line = "• <b>" + esc_(v) + "</b> — " + s + (when ? (" — " + esc_(when)) : "");
        if (subj) line += "<br/><font color=\"#777777\">" + esc_(subj.slice(0, 60)) + "</font>";

        hs.addWidget(CardService.newTextParagraph().setText(line));
      });

      hs.addWidget(
        CardService.newTextParagraph().setText("<font color=\"#777777\">Showing last 3 of 10 stored scans</font>")
      );
    }

    card.addSection(hs);
  } catch (e) {
    // don't fail the whole card if history fails
  }

  return [card.build()];
}

/***********************
 * CARD SECTIONS
 ***********************/
var VERDICT_ICONS = { SAFE: "🟢", SUSPICIOUS: "🟡", MALICIOUS: "🔴" };

// Always visible: verdict, final score and the AI probability
function buildVerdictSection_(result) {
  var verdict = String(result.verdict || "UNKNOWN").toUpperCase();
  var llm = result.llm;
  var aiText = llm && llm.available ? llm.phishing_probability + "%" : "Unavailable";

  return CardService.newCardSection()
    .addWidget(field_("Verdict", (VERDICT_ICONS[verdict] || "⚪") + " " + verdict))
    .addWidget(field_("Risk score", clamp100_(result.score) + " / 100"))
    .addWidget(field_("AI probability", aiText));
}

// Always visible: one line for SPF, DKIM and DMARC
function buildAuthSection_(auth) {
  var text = auth.status === "ok"
    ? authBadge_("SPF", auth.spf) + "   " + authBadge_("DKIM", auth.dkim) + "   " + authBadge_("DMARC", auth.dmarc)
    : "⚠️ Not available";
  return CardService.newCardSection().addWidget(field_("Sender authentication", text));
}

function authBadge_(name, value) {
  var icon = value === "pass" ? "✅" : value === "fail" ? "❌" : "⚠️";
  return icon + " " + name;
}

function buildAiSection_(llm) {
  var section = collapsedSection_("AI analysis details");
  section.addWidget(paragraph_(esc_(llm.summary || "No summary")));
  if (llm.impersonation && llm.impersonation.detected) {
    section.addWidget(field_("Impersonation", llm.impersonation.claimed_identity || "Unknown entity"));
  }
  (llm.reasons || []).forEach(function (r) {
    section.addWidget(paragraph_("• " + esc_(r)));
  });
  return section;
}

function buildIndicatorsSection_(indicators) {
  var section = collapsedSection_("Technical indicators");
  var top = indicators.slice().sort(function (a, b) { return (b.points || 0) - (a.points || 0); }).slice(0, 7);
  if (!top.length) return section.addWidget(paragraph_("No indicators"));

  top.forEach(function (x) {
    var points = x.points || 0;
    var row = field_((points >= 0 ? "+" : "") + points + " pts", x.title);
    // The AI summary is already in its own section
    if (x.details && !/^AI analysis: /.test(x.title)) row.setBottomLabel(ltr_(esc_(x.details)));
    section.addWidget(row);
  });
  return section;
}

/***********************
 * CARD WIDGETS
 ***********************/
function collapsedSection_(title) {
  return CardService.newCardSection()
    .setHeader(title)
    .setCollapsible(true)
    .setNumUncollapsibleWidgets(0);
}

function field_(label, value) {
  return CardService.newDecoratedText()
    .setTopLabel(ltr_(label))
    .setText("<b>" + ltr_(esc_(value)) + "</b>")
    .setWrapText(true);
}

function paragraph_(html) {
  return CardService.newTextParagraph().setText(ltr_(html));
}

function actionButton_(text, functionName, parameters) {
  return CardService.newTextButton()
    .setText(text)
    .setOnClickAction(CardService.newAction().setFunctionName(functionName).setParameters(parameters));
}

// Left-to-right marks keep "28 / 100" and punctuation in order when Gmail runs in Hebrew
function ltr_(s) {
  return "\u200E" + s + "\u200E";
}

/***********************
 * BLACKLIST ACTIONS
 ***********************/
function blockSender(e) {
  var email = e.parameters.email;

  backendFetch_("/settings/blacklist", {
    method: "post",
    contentType: "application/json",
    payload: JSON.stringify({ email: email })
  });

  return CardService.newActionResponseBuilder()
    .setNotification(CardService.newNotification().setText("Blocked: " + email))
    .build();
}

function unblockSender(e) {
  var email = e.parameters.email;

  backendFetch_("/settings/blacklist/" + encodeURIComponent(email),
    {
      method: "delete"
    }
  );

  return CardService.newActionResponseBuilder()
    .setNotification(CardService.newNotification().setText("Removed: " + email))
    .build();
}

/***********************
 * BACKEND CALLS
 ***********************/
// Every request goes through here, so the token is added in one place
function backendFetch_(path, options) {
  var token = PropertiesService.getScriptProperties().getProperty(API_TOKEN_PROPERTY);
  if (!token) throw new Error("API_TOKEN is not set in Script Properties");

  options = options || {};
  options.headers = {
    "ngrok-skip-browser-warning": "1",
    "Authorization": "Bearer " + token
  };
  return UrlFetchApp.fetch(BACKEND_BASE_URL + path, options);
}

function callBackendScan_(payload) {
  var resp = backendFetch_("/scan", {
    method: "post",
    contentType: "application/json",
    payload: JSON.stringify(payload)
  });

  return JSON.parse(resp.getContentText());
}

function callBackendHistory_(limit) {
  var resp = backendFetch_("/history?limit=" + encodeURIComponent(limit || 3),
    {
      method: "get"
    }
  );

  return JSON.parse(resp.getContentText());
}

/***********************
 * HELPERS
 ***********************/
function extractEmail_(s) {
  var m = String(s || "").match(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/i);
  return m ? m[0] : "";
}

function extractUrls_(plain, html) {
  var text = (plain || "") + "\n" + (html || "");
  var regex = /(https?:\/\/[^\s"'<>]+)/ig;
  var arr = [], m;
  while ((m = regex.exec(text)) !== null) arr.push(m[1]);
  return arr;
}

function normalizeUrls_(urls) {
  var seen = {};
  var out = [];
  (urls || []).forEach(function (u) {
    u = String(u || "").trim();
    if (!u || seen[u]) return;
    seen[u] = true;
    out.push(u);
  });
  return out;
}

function extractAttachmentsMeta_(message) {
  var atts = [];
  var hasZip = false;
  try {
    var blobs = message.getAttachments({ includeInlineImages: false }) || [];
    blobs.forEach(function (b) {
      var name = b.getName() || "";
      var lower = name.toLowerCase();
      var isZip = lower.endsWith(".zip");
      if (isZip) hasZip = true;
      atts.push({ filename: name, isZip: isZip });
    });
  } catch (e) {}
  return { attachments: atts, hasZip: hasZip };
}

function safeGetReplyTo_(message) {
  try { return message.getReplyTo() || ""; } catch (e) { return ""; }
}

function safeGetHeader_(message, name) {
  try { return message.getHeader(name) || ""; } catch (e) { return ""; }
}

function safeGetDate_(message) {
  try { return message.getDate().toISOString(); } catch (e) { return ""; }
}

function stripHtml_(html) {
  return String(html || "").replace(/<[^>]+>/g, " ");
}

function normalizeWhitespace_(s) {
  return String(s || "").replace(/\s+/g, " ").trim();
}

function clamp100_(n) {
  return Math.max(0, Math.min(100, Number(n || 0)));
}

function esc_(s) {
  return String(s || "").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

function timeAgo_(iso) {
  try {
    var t = new Date(iso).getTime();
    var diff = Date.now() - t;
    if (diff < 0) diff = 0;

    var sec = Math.floor(diff / 1000);
    if (sec < 60) return sec + "s ago";

    var min = Math.floor(sec / 60);
    if (min < 60) return min + "m ago";

    var hr = Math.floor(min / 60);
    if (hr < 24) return hr + "h ago";

    var day = Math.floor(hr / 24);
    return day + "d ago";
  } catch (e) {
    return "";
  }
}

function buildErrorCard_(title, details) {
  return CardService.newCardBuilder().addSection(
    CardService.newCardSection().addWidget(
      CardService.newTextParagraph().setText(title + ": " + details)
    )
  );
}

function viewBlacklist() {
  var resp = backendFetch_("/settings/blacklist",
    {
      method: "get"
    }
  );

  var list = JSON.parse(resp.getContentText());

  var text = list.length
    ? list.join("\n")
    : "Blacklist is empty";

  return CardService.newActionResponseBuilder()
    .setNotification(
      CardService.newNotification().setText(text)
    )
    .build();
}