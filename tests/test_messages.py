import os
import pytest
from app.messages import analyze

MODEL = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data", "phish_model.joblib")

PHISH = [
    "Poste Express : votre colis est retenu. Réglez 150 DA de frais avant 24h sinon il sera retourné : poste-express-dz.top/pay",
    "مبروك! لقد ربحت جائزة، اضغط هنا لتأكيد بياناتك البنكية خلال 24 ساعة http://bit.ly/x1",
    "Mabrouk rbe7ti 50000 DA, clicki 3la had lien bach tsta9bel jaiza: http://dz-gift.xyz",
    "URGENT : votre compte Djezzy sera suspendu. Confirmez votre mot de passe sur http://185.23.44.9/login",
]
LEGIT = [
    "Votre code de vérification Ooredoo est 482913. Ne le partagez avec personne.",
    "Salut, on se voit demain à 18h au café ?",
    "Algérie Poste : votre colis est arrivé au bureau d'Oran. Suivi sur https://poste.dz/suivi",
    "Rappel : rendez-vous demain à 10h au cabinet. Répondez OUI pour confirmer.",
    "تذكير: الاجتماع غدا الساعة 10 صباحا، يرجى التأكيد.",
]


@pytest.mark.parametrize("text", PHISH)
@pytest.mark.parametrize("model", [None, MODEL])
def test_phishing_is_high(text, model):
    r = analyze(text, model)
    assert r["level"] == "high", r


@pytest.mark.parametrize("text", LEGIT)
@pytest.mark.parametrize("model", [None, MODEL])
def test_legit_is_low(text, model):
    r = analyze(text, model)
    assert r["level"] == "low", r


def test_reasons_are_bilingual_and_ml_flag():
    r = analyze(PHISH[0], MODEL)
    assert r["ml_used"] and all(x["fr"] and x["ar"] for x in r["reasons"]) and r["advice"]["fr"] and r["advice"]["ar"]


def test_lookalike_brand_domain_detected():
    r = analyze("Ooredoo : cliquez ici https://ooredoo-recharge.xyz/promo", None)
    ids = {x["id"] for x in r["reasons"]}
    assert "brand_mismatch" in ids and "bad_tld" in ids


def test_official_domain_not_flagged_as_mismatch():
    r = analyze("Ooredoo : votre facture est disponible sur https://www.ooredoo.dz/mon-compte", None)
    assert "brand_mismatch" not in {x["id"] for x in r["reasons"]}
