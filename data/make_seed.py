# -*- coding: utf-8 -*-
"""Generate a SYNTHETIC seed dataset of phishing / legitimate messages (FR, AR, darija in latin script).
It bootstraps the model for the demo. For real use, add genuine anonymised messages to data/messages_real.csv."""
import csv
import os
import random

random.seed(2026)
BRANDS = [("Algérie Poste", "بريد الجزائر", "poste"), ("Ooredoo", "أوريدو", "ooredoo"), ("Djezzy", "جازي", "djezzy"),
          ("Mobilis", "موبيليس", "mobilis"), ("Algérie Télécom", "اتصالات الجزائر", "algerietelecom"),
          ("Sonelgaz", "سونلغاز", "sonelgaz"), ("SEAAL", "سيال", "seaal"), ("Yassir", "ياسير", "yassir"), ("Facebook", "فيسبوك", "facebook")]
OFFICIAL = {"poste": "https://poste.dz/suivi", "ooredoo": "https://www.ooredoo.dz/mon-compte", "djezzy": "https://www.djezzy.dz/offres",
            "mobilis": "https://www.mobilis.dz/espace-client", "algerietelecom": "https://www.algerietelecom.dz/factures",
            "sonelgaz": "https://www.sonelgaz.dz/paiement", "seaal": "https://www.seaal.dz/factures", "yassir": "https://yassir.com/help",
            "facebook": "https://www.facebook.com/help"}
TLDS = ["top", "xyz", "click", "icu", "site", "online", "live", "cfd", "sbs", "buzz", "shop", "vip", "link", "cc"]
WORDS = ["pay", "secure", "verify", "colis", "gift", "update", "login", "facture", "promo", "info", "service", "client"]
CITIES = ["Oran", "Alger", "Sétif", "Annaba", "Constantine", "Blida", "Tlemcen", "Béjaïa"]
MONTHS = ["octobre", "novembre", "décembre", "janvier"]
DAYS = ["lundi", "mardi", "mercredi", "jeudi", "dimanche"]


def fake_url(slug):
    r = random.random()
    if r < 0.15:
        return random.choice(["bit.ly", "cutt.ly", "tinyurl.com", "rb.gy"]) + "/" + "".join(random.choices("abcXYZ123456", k=6))
    if r < 0.25:
        return "http://" + ".".join(str(random.randint(11, 220)) for _ in range(4)) + "/" + random.choice(WORDS)
    scheme = random.choice(["", "http://", "https://"])
    host = random.choice([f"{slug}-{random.choice(WORDS)}-dz", f"{slug}{random.choice(WORDS)}", f"dz-{random.choice(WORDS)}-{slug}"])
    return f"{scheme}{host}.{random.choice(TLDS)}/{random.choice(WORDS)}{random.randint(1, 99)}"


PHISH = [  # (lang, template)
    ("fr", "{b} : votre colis est retenu. Réglez {amt} DA de frais avant 24h sinon il sera retourné : {u}"),
    ("fr", "Votre compte {b} sera suspendu aujourd'hui. Vérifiez vos informations immédiatement : {u}"),
    ("fr", "Félicitations ! Vous avez gagné un cadeau {b}. Cliquez ici pour le recevoir : {u}"),
    ("fr", "URGENT : activité suspecte sur votre carte. Confirmez votre mot de passe et le code reçu par SMS ici : {u}"),
    ("fr", "{b} : facture impayée de {amt} DA. Payez maintenant pour éviter la coupure : {u}"),
    ("fr", "Concours {b} : tirage au sort, répondez avant minuit et saisissez vos coordonnées bancaires {u}"),
    ("fr", "Mise à jour de sécurité requise. Connectez-vous pour éviter le blocage de votre compte {b} : {u}"),
    ("fr", "Bonjour, votre remboursement de {amt} DA est prêt. Renseignez votre numéro de carte : {u}"),
    ("fr", "Dernier avertissement : votre ligne {b} sera désactivée. Rechargez via {u}"),
    ("fr", "Offre exclusive {b} : 20 Go gratuits, activez sur {u} avant 24h"),
    ("fr", "Votre compte {b} est suspendu. Envoyez le code reçu par SMS au 0555 12 34 56 pour le réactiver."),
    ("ar", "مبروك! لقد ربحت جائزة من {ba}. اضغط هنا لاستلامها: {u}"),
    ("ar", "عاجل: سيتم إيقاف حسابك خلال 24 ساعة. أكد بياناتك البنكية: {u}"),
    ("ar", "طردك محتجز. ادفع رسوم {amt} دج عبر الرابط: {u}"),
    ("ar", "تنبيه أمني: تم تجميد بطاقتك. أدخل الرقم السري ورمز التحقق: {u}"),
    ("ar", "هدية مجانية من {ba}، سحب اليوم فقط، اضغط: {u}"),
    ("ar", "فاتورتك غير مسددة بقيمة {amt} دج، ادفع الآن لتجنب القطع: {u}"),
    ("ar", "حسابك في {ba} موقوف. أرسل رمز التحقق الذي وصلك عبر رسالة إلى 0555123456 لإعادة تفعيله."),
    ("dz", "Mabrouk rbe7ti {amt} DA, clicki 3la had lien bach tsta9bel jaiza: {u}"),
    ("dz", "3ajel: compte dyalk ghadi ytbloqa lyoum. Dkhol w confirmi code: {u}"),
    ("dz", "Colis dyalk mbloqi, khlas {amt} DA fissa 3la {u}"),
    ("dz", "Hdiya majaniya men {b}, clicki hna 9bel ma tkhlas l'offre: {u}"),
]
LEGIT = [
    ("fr", "Votre code de vérification {b} est {code}. Ne le partagez avec personne."),
    ("fr", "Rappel : rendez-vous demain à {h}h au cabinet. Répondez OUI pour confirmer."),
    ("fr", "{b} : votre colis est arrivé au bureau de {city}. Présentez votre pièce d'identité. Suivi : {o}"),
    ("fr", "Salut, on se voit demain à {h}h au café ? J'amène les documents."),
    ("fr", "Votre facture de {m} est disponible sur votre espace client {o}. Merci de votre confiance."),
    ("fr", "Réunion d'équipe reportée à jeudi {h}h. Merci de confirmer votre présence."),
    ("fr", "Votre virement de {amt} DA a bien été reçu. Solde consultable en agence."),
    ("fr", "Bonjour, ci-joint le compte rendu de la réunion. Bonne journée."),
    ("fr", "Promotion {b} : 10 Go offerts pour toute recharge de 500 DA, détails sur {o}"),
    ("fr", "Votre commande n°{code} a été expédiée. Livraison prévue {d}."),
    ("fr", "Rappel : le cours de demain commence à {h}h en salle 12."),
    ("fr", "Votre rendez-vous médical est confirmé pour {d} à {h}h."),
    ("ar", "رمز التحقق الخاص بك هو {code}. لا تشارك هذا الرمز مع أي شخص."),
    ("ar", "تذكير: الاجتماع غدا الساعة {h} صباحا، يرجى التأكيد."),
    ("ar", "تم استلام تحويلك بقيمة {amt} دج. شكرا لثقتكم."),
    ("ar", "مرحبا، هل نلتقي غدا في المقهى؟ سأحضر الوثائق."),
    ("ar", "فاتورتك لشهر {m} متاحة على {o}"),
    ("ar", "طردك وصل إلى مكتب البريد في {city}. تفضل بإحضار بطاقة الهوية. {o}"),
    ("dz", "Salut khouya, nchoufou ghodwa f {h}h f l'café ?"),
    ("dz", "Rappel : l'cours ghodwa f {h}h, ma tensach les documents."),
    ("dz", "Code dyalek howa {code}. Ma tpartajihch m3a ta wa7ed."),
    ("dz", "Merci bzaf, l'commande wslat lyoum."),
]


def fill(tpl, official=False):
    b, ba, slug = random.choice(BRANDS)
    return tpl.format(b=b, ba=ba, u=fake_url(slug), o=OFFICIAL[slug], amt=random.choice([100, 150, 200, 450, 1200, 5000, 25000, 50000]),
                      code=random.randint(100000, 999999), h=random.randint(8, 18), city=random.choice(CITIES),
                      m=random.choice(MONTHS), d=random.choice(DAYS))


def main():
    rows = []
    for label, tpls in ((1, PHISH), (0, LEGIT)):
        for i, (lang, tpl) in enumerate(tpls):
            for _ in range(25):
                rows.append((fill(tpl), label, f"{'P' if label else 'L'}{i}", lang))
    random.shuffle(rows)
    out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "messages_seed.csv")
    with open(out, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f); w.writerow(["text", "label", "template_id", "lang"]); w.writerows(rows)
    print("wrote", out, len(rows), "rows")


if __name__ == "__main__":
    main()
