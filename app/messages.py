# -*- coding: utf-8 -*-
"""HISN Phish – vérificateur de message : règles explicables (FR / AR / darija) + modèle d'apprentissage automatique.

Final score = RULE_W * rules + ML_W * ML probability (rules dominate: explainable, and the ML seed data is small). Rules give the human-readable reasons; the ML model (TF-IDF on
character n-grams + logistic regression) adds robustness to wording we did not anticipate."""
import ipaddress
import json
import os
import re
import unicodedata
from functools import lru_cache
from urllib.parse import urlsplit

URL_RE = re.compile(r"(?i)\b((?:https?://|www\.)[^\s<>\"'«»]+|(?:[a-z0-9-]+\.)+(?:top|xyz|click|icu|site|online|live|cfd|sbs|buzz|shop|vip|link|cc|tk|ml|ga|cf|gq|ws|info|dz|com|net|org)(?:/[^\s<>\"'«»]*)?)")
RULE_W, ML_W = 0.75, 0.25
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "cutt.ly", "rb.gy", "is.gd", "goo.gl", "ow.ly", "shorturl.at", "tiny.cc", "s.id"}
BAD_TLDS = {"top", "xyz", "click", "icu", "site", "online", "live", "cfd", "sbs", "buzz", "shop", "vip", "link", "cc", "tk", "ml", "ga", "cf", "gq", "ws"}
SECOND_LEVEL_DZ = {"com", "gov", "org", "edu", "net", "asso", "pol", "art"}

# (rule id, weight, regex list on normalised text, FR reason, AR reason)
TEXT_RULES = [
    ("urgency", 20, [r"urgent", r"immediate", r"dernier delai", r"avant \d+ ?h", r"sous \d+ ?(h|heures)", r"\b24 ?h", r"expire", r"derniere chance",
                     r"عاجل", r"فورا", r"خلال \d+ ساعة", r"اخر فرصة", r"3ajel", r"fissa", r"dork"],
     "Message qui crée une fausse urgence", "رسالة تخلق استعجالاً مصطنعاً"),
    ("threat", 20, [r"suspendu", r"bloque", r"desactive", r"cloture", r"supprime", r"retenu", r"retourne", r"compte .{0,15}(limite|gele)",
                    r"مجمد", r"تم ايقاف", r"سيتم حظر", r"موقوف", r"محظور", r"tm 7bs", r"bloqui"],
     "Menace de blocage, suspension ou perte", "تهديد بالحظر أو التعليق أو الفقدان"),
    ("credentials", 25, [r"mot de passe", r"identifiant", r"\bcode\b.{0,30}(confirm|valid|secret|recu|sms)", r"\botp\b", r"code pin", r"numero de carte",
                         r"coordonnees bancaires", r"verifi\w+ votre (compte|identite|carte)", r"mettre a jour (vos|votre)",
                         r"كلمة المرور", r"رمز التحقق", r"الرقم السري", r"بيانات.{0,10}(بنكية|البطاقة)", r"تاكيد (حسابك|بياناتك)"],
     "Demande d'informations confidentielles (mot de passe, code, carte)", "طلب معلومات سرية (كلمة المرور أو الرمز أو البطاقة)"),
    ("payment", 20, [r"\breglez\b", r"\bpayez\b", r"\bpayer\b", r"frais de (livraison|douane|dossier)", r"\d+ ?(da|dzd|dinars?)\b",
                     r"ادفع", r"رسوم", r"دفع", r"\d+ ?(دج|دينار)", r"khlas", r"khalles"],
     "Demande de paiement par lien", "طلب دفع عبر رابط"),
    ("reward", 25, [r"felicitations", r"vous avez gagne", r"\bgagnant", r"cadeau", r"tirage", r"concours", r"offre exclusive", r"gratuit",
                    r"مبروك", r"ربحت", r"جائزة", r"هدية", r"سحب", r"mabrouk", r"rb[a-z0-9]*7t", r"jaiza", r"hdiya"],
     "Promesse de gain ou de cadeau", "وعد بجائزة أو هدية"),
    ("click", 10, [r"cliquez", r"clique[zr]? (ici|sur)", r"appuyez", r"connectez-vous", r"اضغط", r"انقر", r"clicki", r"dkhol"],
     "Incitation à cliquer immédiatement", "حثّ على النقر الفوري"),
]
BENIGN = [(r"ne le (partagez|communiquez|donnez) (avec|a) personne", r"ne partagez (ce|votre) code", r"لا تشارك(ه)? (هذا )?(الرمز|الكود)", r"ma tpartajhach", r"do not share")]

W_URL = {"shortener": 25, "bad_tld": 25, "ip_host": 30, "punycode": 20, "hyphens": 10, "plain_http": 8, "brand_mismatch": 40}
REASONS = {
    "shortener": ("Lien raccourci qui cache la destination réelle", "رابط مختصر يخفي الوجهة الحقيقية"),
    "bad_tld": ("Extension de domaine très utilisée dans les arnaques (.top, .xyz, .click…)", "امتداد نطاق شائع في عمليات الاحتيال (.top و.xyz و.click…)"),
    "ip_host": ("Lien vers une adresse IP au lieu d'un nom de site", "رابط إلى عنوان IP بدل اسم موقع"),
    "punycode": ("Nom de domaine avec caractères trompeurs (punycode)", "اسم نطاق بأحرف مضللة (Punycode)"),
    "hyphens": ("Nom de domaine inhabituel (nombreux tirets ou sous-domaines)", "اسم نطاق غير معتاد (شرطات أو نطاقات فرعية كثيرة)"),
    "plain_http": ("Lien non sécurisé (http://)", "رابط غير آمن (http://)"),
    "brand_mismatch": ("Imite une marque connue mais le lien n'est pas son site officiel", "ينتحل علامة معروفة لكن الرابط ليس موقعها الرسمي"),
    "benign": ("Message de type code de vérification sans lien (rappel : ne jamais le partager)", "رسالة رمز تحقق بلا رابط (تذكير: لا تشاركه أبدًا)"),
}


def normalize(text: str) -> str:
    t = unicodedata.normalize("NFKD", text.lower())
    t = "".join(c for c in t if not unicodedata.combining(c))                 # drop latin accents + arabic tashkeel
    t = re.sub("[أإآ]", "ا", t).replace("ى", "ي").replace("ة", "ه").replace("ـ", "")
    return re.sub(r"\s+", " ", t)


def registered_domain(host: str) -> str:
    parts = host.split(".")
    if len(parts) >= 3 and parts[-1] == "dz" and parts[-2] in SECOND_LEVEL_DZ:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


@lru_cache(maxsize=1)
def _brands() -> dict:
    p = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data", "brands.json")
    with open(p, encoding="utf-8") as f:
        raw = json.load(f)["brands"]
    return {k: {"kw": [normalize(x) for x in v["keywords"]], "domains": v["domains"]} for k, v in raw.items()}


def extract_urls(text: str) -> list[str]:
    urls = []
    for m in URL_RE.finditer(text):
        u = m.group(1).rstrip(".,;:!?)»")
        if u not in urls:
            urls.append(u)
    return urls


def analyze_url(url: str, brands_in_text: set[str]) -> dict:
    u = url if re.match(r"(?i)^https?://", url) else "http://" + url.removeprefix("www.") if url.lower().startswith("www.") else "http://" + url
    plain = url.lower().startswith("http://")
    sp = urlsplit(u)
    host = (sp.hostname or "").lower()
    flags: list[str] = []
    try:
        ipaddress.ip_address(host); flags.append("ip_host")
    except ValueError:
        pass
    reg = registered_domain(host)
    if reg in SHORTENERS or host in SHORTENERS:
        flags.append("shortener")
    tld = host.rsplit(".", 1)[-1] if "." in host else ""
    if tld in BAD_TLDS:
        flags.append("bad_tld")
    if "xn--" in host:
        flags.append("punycode")
    if host.count("-") >= 3 or host.count(".") >= 4:
        flags.append("hyphens")
    if plain:
        flags.append("plain_http")
    # brand impersonation: brand named in the text or in the host, but host not an official domain of that brand
    official_hit, mismatch = False, False
    host_n = normalize(host)
    for name, b in _brands().items():
        official = any(host == d or host.endswith("." + d) for d in b["domains"])
        in_host = any(len(k) > 3 and k.replace(" ", "") in host_n.replace("-", "") for k in b["kw"]) or name in host_n
        if official:
            official_hit = True
        elif in_host or name in brands_in_text:
            if in_host or name in brands_in_text:
                mismatch = True
    if mismatch and not official_hit:
        flags.append("brand_mismatch")
    return {"url": url, "host": host, "flags": flags, "official": official_hit}


def rule_analysis(text: str) -> dict:
    t = normalize(text)
    reasons, score, hits = [], 0, []
    for rid, w, pats, fr, ar in TEXT_RULES:
        if any(re.search(p, t) for p in pats):
            score += w; hits.append(rid); reasons.append({"id": rid, "fr": fr, "ar": ar, "weight": w})
    brands_in_text = {n for n, b in _brands().items() if any(re.search(r"(?<![a-z0-9])" + re.escape(k) + r"(?![a-z0-9])", t) for k in b["kw"])}
    urls = [analyze_url(u, brands_in_text) for u in extract_urls(text)]
    url_flags: set[str] = set()
    for u in urls:
        url_flags.update(u["flags"])
    for fl in sorted(url_flags, key=lambda f: -W_URL[f]):
        score += W_URL[fl]
        reasons.append({"id": fl, "fr": REASONS[fl][0], "ar": REASONS[fl][1], "weight": W_URL[fl]})
    if urls and all(u["official"] for u in urls) and not url_flags:
        score -= 25
    if not urls and any(re.search(p, t) for p in BENIGN[0]):
        score -= 25
        reasons.append({"id": "benign", "fr": REASONS["benign"][0], "ar": REASONS["benign"][1], "weight": -25})
    # a text-only message with a single weak signal is not enough to be called dangerous
    return {"score": max(0, min(100, score)), "reasons": reasons, "urls": urls, "hits": hits}


# ───────────────────────── ML ─────────────────────────
def ml_view(text: str) -> str:
    """Text fed to the model: URLs replaced by tokens that keep the useful signal (tld, shortener, brand words)."""
    def repl(m):
        u = m.group(1)
        host = (urlsplit(u if "://" in u else "http://" + u).hostname or "").lower()
        tld = host.rsplit(".", 1)[-1] if "." in host else "x"
        return f" URLTOKEN tld_{tld} {'short_url' if registered_domain(host) in SHORTENERS else ''} {host.replace('-', ' ').replace('.', ' ')} "
    return normalize(URL_RE.sub(repl, text))


class MLModel:
    def __init__(self, path: str):
        self.pipe = None
        self.path = path
        try:
            import joblib
            if os.path.exists(path):
                self.pipe = joblib.load(path)
        except Exception:
            self.pipe = None

    @property
    def ready(self) -> bool:
        return self.pipe is not None

    def proba(self, text: str) -> float | None:
        if not self.ready:
            return None
        return float(self.pipe.predict_proba([ml_view(text)])[0][1])


_models: dict[str, MLModel] = {}


def get_model(path: str) -> MLModel:
    if path not in _models:
        _models[path] = MLModel(path)
    return _models[path]


def analyze(text: str, model_path: str | None = None) -> dict:
    text = text.strip()
    rules = rule_analysis(text)
    p = get_model(model_path).proba(text) if model_path else None
    final = rules["score"] if p is None else round(RULE_W * rules["score"] + ML_W * 100 * p)
    final = max(0, min(100, final))
    level = "low" if final < 35 else "medium" if final < 65 else "high"
    advice = {
        "low": ("Aucun signal fort détecté. Restez prudent : en cas de doute, contactez l'organisme par son canal officiel.",
                "لم تُرصد مؤشرات قوية. ومع ذلك كن حذرًا: عند الشك تواصل مع الجهة عبر قناتها الرسمية."),
        "medium": ("Message suspect. Ne cliquez pas et ne répondez pas avant d'avoir vérifié auprès de l'organisme par son canal officiel.",
                   "رسالة مشبوهة. لا تضغط على أي رابط ولا ترد قبل التحقق من الجهة عبر قناتها الرسمية."),
        "high": ("Très probablement une arnaque (phishing). Ne cliquez pas, ne communiquez aucun code, supprimez le message et signalez-le.",
                 "على الأرجح عملية احتيال (تصيّد). لا تضغط على الرابط ولا تشارك أي رمز، احذف الرسالة وأبلغ عنها."),
    }[level]
    return {"risk": final, "level": level, "rule_score": rules["score"],
            "ml_probability": None if p is None else round(p, 3), "ml_used": p is not None,
            "reasons": sorted(rules["reasons"], key=lambda r: -r["weight"]), "urls": rules["urls"],
            "advice": {"fr": advice[0], "ar": advice[1]}}
