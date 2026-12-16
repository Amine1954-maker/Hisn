"use strict";
/* HISN MVP front-end: vanilla JS, no dependency. All dynamic data goes through textContent (no innerHTML => no XSS). */
const T = {
  fr: {
    tagline: "Le bouclier cyber des petites entreprises", s1_title: "1. Prouvez que ce domaine est à vous",
    s1_intro: "Par éthique et par loi, HISN n'analyse que les domaines dont vous êtes propriétaire.",
    s1_btn: "Continuer", s1_how: "Choisissez UNE des deux méthodes, puis cliquez sur « Vérifier » :",
    s1_dns: "Méthode A – Enregistrement DNS", s1_file: "Méthode B – Fichier sur votre site", s1_name: "Nom", s1_value: "Valeur", s1_content: "Contenu",
    s1_verify: "Vérifier", s1_ok: "Propriété vérifiée ✔", s1_ko: "Non vérifié : ", s1_wait: "Vérification…",
    s2_title: "2. Diagnostic de sécurité", s2_intro: "Analyse passive et non intrusive (HTTPS, en-têtes, e-mail, ports courants). Durée : ~1 minute.",
    s2_btn: "Lancer le diagnostic", s2_run: "Analyse en cours…", s2_print: "Imprimer / PDF", s2_findings: "Plan d'action (priorités en premier)",
    s2_done: "Analyse terminée", score: "Score", sev_high: "ÉLEVÉ", sev_medium: "MOYEN", sev_low: "FAIBLE", st_pass: "OK", st_skipped: "NON ÉVALUÉ",
    fix: "À faire : ", s3_title: "Vérificateur de message", s3_intro: "Collez un SMS, un e-mail ou un message WhatsApp suspect.",
    s3_ph: "Collez le message ici…", s3_btn: "Vérifier le message", empty_msg: "Veuillez saisir un message avant de lancer l'analyse.", s3_examples: "Exemples :",
    ex0: "Faux colis", ex1: "Code légitime", ex2: "Darija",
    risk_low: "Risque faible", risk_medium: "Risque moyen", risk_high: "Risque élevé", why: "Pourquoi :", none: "Aucun signal fort.",
    foot: "HISN – MVP éducatif. Un score élevé n'est pas une garantie d'absence de risque.", err: "Erreur : ", bad_json: "Réponse inattendue du serveur",
    ml: "Modèle IA : ", scanned: "Analysé le "
  },
  ar: {
    tagline: "درع الشركات الصغيرة الرقمي", s1_title: "1. أثبت أن هذا النطاق ملك لك",
    s1_intro: "أخلاقيًا وقانونيًا، لا يحلل حصن إلا النطاقات التي تملكها.",
    s1_btn: "متابعة", s1_how: "اختر إحدى الطريقتين ثم اضغط «تحقق»:",
    s1_dns: "الطريقة أ – سجل DNS", s1_file: "الطريقة ب – ملف على موقعك", s1_name: "الاسم", s1_value: "القيمة", s1_content: "المحتوى",
    s1_verify: "تحقق", s1_ok: "تم التحقق من الملكية ✔", s1_ko: "لم يتم التحقق: ", s1_wait: "جارٍ التحقق…",
    s2_title: "2. فحص الأمان", s2_intro: "تحليل سلبي وغير تدخلي (HTTPS والترويسات والبريد والمنافذ الشائعة). المدة: نحو دقيقة.",
    s2_btn: "ابدأ الفحص", s2_run: "جارٍ التحليل…", s2_print: "طباعة / PDF", s2_findings: "خطة العمل (الأولويات أولاً)",
    s2_done: "اكتمل التحليل", score: "النتيجة", sev_high: "عالٍ", sev_medium: "متوسط", sev_low: "منخفض", st_pass: "سليم", st_skipped: "غير مُقيَّم",
    fix: "المطلوب: ", s3_title: "فاحص الرسائل", s3_intro: "الصق رسالة نصية أو بريدًا إلكترونيًا أو رسالة واتساب مشبوهة.",
    s3_ph: "الصق الرسالة هنا…", s3_btn: "افحص الرسالة", empty_msg: "يرجى إدخال رسالة قبل تشغيل التحليل.", s3_examples: "أمثلة:",
    ex0: "طرد مزيف", ex1: "رمز سليم", ex2: "دارجة",
    risk_low: "خطر منخفض", risk_medium: "خطر متوسط", risk_high: "خطر مرتفع", why: "السبب:", none: "لا مؤشرات قوية.",
    foot: "حصن – نموذج تعليمي أولي. النتيجة المرتفعة لا تضمن انعدام الخطر.", err: "خطأ: ", bad_json: "استجابة غير متوقعة من الخادم",
    ml: "نموذج الذكاء الاصطناعي: ", scanned: "تاريخ الفحص: "
  }
};
const EXAMPLES = [
  "Poste Express : votre colis est retenu. Réglez 150 DA de frais avant 24h sinon il sera retourné : poste-express-dz.top/pay",
  "Votre code de vérification Ooredoo est 482913. Ne le partagez avec personne.",
  "Mabrouk rbe7ti 50000 DA, clicki 3la had lien bach tsta9bel jaiza: http://dz-gift.xyz"
];
let lang = "fr", domain = null, lastScan = null, lastMsg = null;
const $ = (id) => document.getElementById(id);
const t = (k) => T[lang][k] || k;

function el(tag, attrs, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) { if (k === "class") e.className = v; else e.setAttribute(k, v); }
  for (const c of kids) e.append(c);
  return e;
}
async function api(path, opts) {
  const r = await fetch(path, Object.assign({ headers: { "Content-Type": "application/json" } }, opts));
  let data = null; try { data = await r.json(); } catch (e) { throw new Error(t("bad_json")); }
  if (!r.ok) throw new Error(typeof data.detail === "string" ? data.detail : JSON.stringify(data.detail));
  return data;
}

function applyLang(l) {
  lang = l; document.documentElement.lang = l; document.documentElement.dir = l === "ar" ? "rtl" : "ltr";
  try { localStorage.setItem("hisn_lang", l); } catch (e) {}
  document.querySelectorAll("[data-i]").forEach((n) => { n.textContent = t(n.dataset.i); });
  document.querySelectorAll("[data-ph]").forEach((n) => { n.placeholder = t(n.dataset.ph); });
  $("tagline").textContent = t("tagline");
  document.querySelectorAll(".lang button").forEach((b) => b.classList.toggle("on", b.dataset.lang === l));
  if (lastScan) renderReport(lastScan);
  if (lastMsg) renderMessage(lastMsg);
}

// ── step 1 : domain + verification ──
$("domainForm").addEventListener("submit", async (e) => {
  e.preventDefault(); $("domainErr").hidden = true;
  try {
    const d = await api("/api/domains", { method: "POST", body: JSON.stringify({ domain: $("domainInput").value }) });
    domain = d; showDomain(d);
  } catch (err) { $("domainErr").textContent = err.message; $("domainErr").hidden = false; }
});
function showDomain(d) {
  $("verifyBox").hidden = false;
  $("dnsName").textContent = d.instructions.dns.name; $("dnsValue").textContent = d.instructions.dns.value;
  $("fileUrl").textContent = d.instructions.file.url; $("fileContent").textContent = d.instructions.file.content;
  if (d.verified) { setMsg("verifyMsg", t("s1_ok"), "ok"); $("step2").hidden = false; }
}
function setMsg(id, text, cls) { const m = $(id); m.textContent = text; m.className = "msg " + (cls || ""); }
$("verifyBtn").addEventListener("click", async () => {
  if (!domain) return; setMsg("verifyMsg", t("s1_wait"));
  try {
    const r = await api(`/api/domains/${domain.id}/verify`, { method: "POST" });
    if (r.verified) { setMsg("verifyMsg", t("s1_ok"), "ok"); $("step2").hidden = false; }
    else setMsg("verifyMsg", t("s1_ko") + r.reason, "bad");
  } catch (err) { setMsg("verifyMsg", t("err") + err.message, "bad"); }
});

// ── step 2 : scan ──
$("scanBtn").addEventListener("click", async () => {
  $("scanBtn").disabled = true; setMsg("scanMsg", t("s2_run")); $("report").hidden = true;
  try {
    const s = await api("/api/scans", { method: "POST", body: JSON.stringify({ domain_id: domain.id }) });
    for (let i = 0; i < 90; i++) {
      await new Promise((r) => setTimeout(r, 1500));
      const r = await api("/api/scans/" + s.scan_id);
      if (r.status === "done") { lastScan = r.result; renderReport(r.result); setMsg("scanMsg", t("s2_done"), "ok"); break; }
      if (r.status === "error") { setMsg("scanMsg", t("err") + r.error, "bad"); break; }
    }
  } catch (err) { setMsg("scanMsg", t("err") + err.message, "bad"); }
  $("scanBtn").disabled = false;
});
const COLORS = { good: "#12B5A6", improve: "#F5A623", critical: "#E5484D" };
function color(score) { return score >= 80 ? COLORS.good : score >= 55 ? COLORS.improve : COLORS.critical; }

function renderReport(res) {
  $("report").hidden = false;
  const g = $("gauge"); g.replaceChildren();
  const ns = "http://www.w3.org/2000/svg", mk = (n, a) => { const e = document.createElementNS(ns, n); for (const k in a) e.setAttribute(k, a[k]); return e; };
  const arc = (a0, a1, col) => {
    const p = (a) => [100 + 80 * Math.cos(Math.PI - a), 100 - 80 * Math.sin(Math.PI - a)];
    const [x0, y0] = p(a0), [x1, y1] = p(a1);
    return mk("path", { d: `M${x0} ${y0} A80 80 0 0 1 ${x1} ${y1}`, fill: "none", stroke: col, "stroke-width": 16 });
  };
  g.append(arc(0, Math.PI * .4, "#E5484D"), arc(Math.PI * .4, Math.PI * .7, "#F5A623"), arc(Math.PI * .7, Math.PI, "#12B5A6"));
  const ang = Math.PI - (res.score / 100) * Math.PI;
  g.append(mk("line", { x1: 100, y1: 100, x2: 100 + 62 * Math.cos(ang), y2: 100 - 62 * Math.sin(ang), stroke: "#0B1F3A", "stroke-width": 4, "stroke-linecap": "round" }),
    mk("circle", { cx: 100, cy: 100, r: 6, fill: "#0B1F3A" }));
  const txt = mk("text", { x: 100, y: 118, "text-anchor": "middle", "font-size": 22, "font-weight": 800, fill: "#0B1F3A" }); txt.textContent = res.score + "/100"; g.append(txt);
  const lv = $("levelLabel"); lv.textContent = res.level_label[lang]; lv.style.color = color(res.score);
  $("scanMeta").textContent = `${res.domain} · ${res.ip || "—"} · ${t("scanned")}${res.scanned_at.replace("T", " ").replace("+00:00", " UTC")}`;
  $("cats").replaceChildren(...res.categories.map((c) => el("div", { class: "cat" }, el("span", {}, c.title[lang]),
    el("div", { class: "bar" }, Object.assign(el("i", {}), { style: `width:${c.score ?? 0}%;background:${color(c.score ?? 0)}` })), el("b", {}, c.score == null ? "—" : String(c.score)))));
  $("findings").replaceChildren(...res.findings.map((f) => {
    const li = el("li", { class: "finding " + f.status });
    const b = f.status === "pass" ? t("st_pass") : f.status === "skipped" ? t("st_skipped") : t("sev_" + f.severity);
    li.append(el("span", { class: "badge " + (f.severity || f.status) }, b), el("strong", {}, f.title[lang]));
    if (f.detail) li.append(el("div", { class: "detail" }, f.detail));
    if (f.advice) li.append(el("div", { class: "fix" }, t("fix") + f.advice[lang]));
    return li;
  }));
}

// ── step 3 : message checker ──
document.querySelectorAll(".chip").forEach((c) => c.addEventListener("click", () => { $("msgInput").value = EXAMPLES[+c.dataset.ex]; }));

$("msgBtn").addEventListener("click", async () => {
  const text = $("msgInput").value.trim();

  // Validate empty or very short messages
  if (text.length < 3) {
    $("msgResult").hidden = false;
    $("riskText").textContent = t("empty_msg");
    $("riskText").style.color = "#E5484D";
    $("riskAdvice").textContent = "";
    $("reasons").replaceChildren();
    $("riskFill").style.width = "0%";
    lastMsg = null;
    return;
  }

  $("msgBtn").disabled = true;

  try {
    lastMsg = await api("/api/messages/check", {
      method: "POST",
      body: JSON.stringify({ text })
    });
    renderMessage(lastMsg);
  } catch (err) {
    $("msgResult").hidden = false;
    $("riskText").textContent = t("err") + err.message;
  }

  $("msgBtn").disabled = false;
});


$("printBtn").addEventListener("click", () => window.print());
document.querySelectorAll(".lang button").forEach((b) => b.addEventListener("click", () => applyLang(b.dataset.lang)));
let saved = "fr"; try { saved = localStorage.getItem("hisn_lang") || "fr"; } catch (e) {}
applyLang(saved === "ar" ? "ar" : "fr");
