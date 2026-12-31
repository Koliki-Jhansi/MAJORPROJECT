"""Multilingual detection, normalization, and localized response helpers."""

from __future__ import annotations

import logging
import re
from typing import Any

from langchain_core.messages import HumanMessage, SystemMessage

from security.sanitizer import sanitize_exception
from services.llm_service import _get_chat_model

logger = logging.getLogger("cybersecurity_soc.multilingual")

LANGUAGE_NAMES: dict[str, str] = {
    "en": "English",
    "te": "Telugu",
    "hi": "Hindi",
    "ta": "Tamil",
    "other": "Other / Non-English",
    "mixed": "Mixed / Multilingual",
}

# Offline lexicon mapping Telugu, Hindi, and Tamil cybersecurity terms/phrases to English equivalents.
MULTILINGUAL_LEXICON: list[tuple[str, str]] = [
    # Telugu
    ("అనుమానాస్పద లాగిన్", "suspicious login"),
    ("తెలియని వ్యక్తి లాగిన్", "unknown person login"),
    ("పాస్‌వర్డ్", "password"),
    ("పాస్వర్డ్", "password"),
    ("నకిలీ ఇమెయిల్", "phishing fake email"),
    ("ఫిషింగ్", "phishing"),
    ("లింక్ క్లిక్", "click link"),
    ("మాల్వేర్", "malware"),
    ("వైరస్", "malware virus"),
    ("ర్యాన్సమ్‌వేర్", "ransomware malware"),
    ("సర్వర్ డౌన్", "server down overload"),
    ("వెబ్‌సైట్ పనిచేయడం లేదు", "website unavailable"),
    ("వెబ్సైట్ పనిచేయడం లేదు", "website unavailable"),
    ("అధిక ట్రాఫిక్", "excessive traffic flood"),
    ("డీడాస్", "ddos"),
    ("బ్రూట్ ఫోర్స్", "brute force"),
    ("లాగిన్ ప్రయత్నాలు", "repeated login attempts"),
    ("విఫలమైన లాగిన్", "failed login attempts"),
    ("డేటాబేస్", "database"),
    ("ఎస్‌క్యూఎల్ ఇంజెక్షన్", "sql injection"),
    ("స్క్రిప్ట్", "malicious script xss"),
    ("పోర్ట్ స్కాన్", "port scan"),
    ("అనధికార యాక్సెస్", "unauthorized access"),
    ("హ్యాక్", "hacked compromise"),
    ("ఖాతా", "account"),
    ("నెమ్మదిగా", "slow overload"),
    ("భద్రత", "security"),
    ("పాస్‌వర్డ్ మర్చిపోయాను", "forgot password"),
    ("పాస్వర్డ్ మర్చిపోయాను", "forgot password"),
    ("పిన్ మర్చిపోయాను", "forgot pin"),
    ("ల్యాప్‌టాప్ తెరవలేకపోతున్నాను", "unable to open laptop"),
    ("ల్యాప్టాప్ తెరవలేకపోతున్నాను", "unable to open laptop"),
    ("ఖాతా లాక్ అయింది", "account locked"),
    # Hindi
    ("संदिग्ध लॉगिन", "suspicious login"),
    ("अज्ञात लॉगिन", "unknown login"),
    ("पासवर्ड", "password"),
    ("फ़िशिंग", "phishing"),
    ("फिशिंग", "phishing"),
    ("नकली ईमेल", "phishing fake email"),
    ("लिंक पर क्लिक", "click link"),
    ("मैलवेयर", "malware"),
    ("वायरस", "malware virus"),
    ("रैनसमवेयर", "ransomware malware"),
    ("सर्वर डाउन", "server down overload"),
    ("वेबसाइट बंद", "website unavailable"),
    ("अत्यधिक ट्रैफ़िक", "excessive traffic flood"),
    ("डीडॉस", "ddos"),
    ("ब्रूट फोर्स", "brute force"),
    ("लॉगिन प्रयास", "repeated login attempts"),
    ("असफल लॉगिन", "failed login attempts"),
    ("डेटाबेस", "database"),
    ("एसक्यूएल इंजेक्शन", "sql injection"),
    ("स्क्रिप्ट", "malicious script xss"),
    ("पोर्ट स्कैन", "port scan"),
    ("अनधिकृत पहुंच", "unauthorized access"),
    ("हैक", "hacked compromise"),
    ("खाता", "account"),
    ("धीमा", "slow overload"),
    ("पासवर्ड भूल गया", "forgot password"),
    ("पासवर्ड भूल गई", "forgot password"),
    ("पिन भूल गया", "forgot pin"),
    ("लैपटॉप नहीं खुल रहा", "unable to open laptop"),
    ("खाता लॉक हो गया", "account locked"),
    # Tamil
    ("சந்தேகத்திற்குரிய உள்நுழைவு", "suspicious login"),
    ("அறியப்படாத உள்நுழைவு", "unknown login"),
    ("கடவுச்சொல்", "password"),
    ("ஃபிஷிங்", "phishing"),
    ("போலி மின்னஞ்சல்", "phishing fake email"),
    ("இணைப்பை கிளிக்", "click link"),
    ("மால்வேர்", "malware"),
    ("வைரஸ்", "malware virus"),
    ("ரான்சம்வேர்", "ransomware malware"),
    ("சர்வர் முடங்கியது", "server down overload"),
    ("இணையதளம் செயல்படவில்லை", "website unavailable"),
    ("அதிக போக்குவரத்து", "excessive traffic flood"),
    ("டிடாஸ்", "ddos"),
    ("ப்ரூட் ஃபோர்ஸ்", "brute force"),
    ("உள்நுழைவு முயற்சிகள்", "repeated login attempts"),
    ("தோல்வியுற்ற உள்நுழைவு", "failed login attempts"),
    ("தரவுத்தளம்", "database"),
    ("எஸ்க்யூஎல் இன்ஜெக்ஷன்", "sql injection"),
    ("ஸ்கிரிப்ட்", "malicious script xss"),
    ("போர்ட் ஸ்கேன்", "port scan"),
    ("அங்கீகரிக்கப்படாத அணுகல்", "unauthorized access"),
    ("ஹேக்", "hacked compromise"),
    ("கணக்கு", "account"),
    ("கடவுச்சொல் மறந்துவிட்டேன்", "forgot password"),
    ("பின் மறந்துவிட்டேன்", "forgot pin"),
    ("லேப்டாப் திறக்க முடியவில்லை", "unable to open laptop"),
    ("கணக்கு பூட்டப்பட்டது", "account locked"),
]

LOCALIZED_HEADERS: dict[str, dict[str, str]] = {
    "en": {
        "summary_prefix": "Incident Assessment",
        "uncertain_note": "Note: Some parts of your message could not be translated with full certainty. Please confirm the English summary below.",
        "follow_up_intro": "To assess this accurately, please clarify:",
    },
    "te": {
        "summary_prefix": "సంఘటన అంచనా (Incident Assessment)",
        "uncertain_note": "గమనిక: మీ సందేశంలోని కొన్ని భాగాలను పూర్తి ఖచ్చితత్వంతో అనువదించలేకపోయాము. దయచేసి క్రింది వివరాలను నిర్ధారించండి.",
        "follow_up_intro": "దీనిని ఖచ్చితంగా అంచనా వేయడానికి, దయచేసి ఈ వివరాలను తెలియజేయండి:",
    },
    "hi": {
        "summary_prefix": "घटना मूल्यांकन (Incident Assessment)",
        "uncertain_note": "नोट: आपके संदेश के कुछ हिस्सों का पूर्ण निश्चितता के साथ अनुवाद नहीं हो सका। कृपया नीचे दिए गए विवरण की पुष्टि करें।",
        "follow_up_intro": "सटीक आकलन के लिए, कृपया स्पष्ट करें:",
    },
    "ta": {
        "summary_prefix": "சம்பவ மதிப்பீடு (Incident Assessment)",
        "uncertain_note": "குறிப்பு: உங்கள் செய்தியின் சில பகுதிகளை முழு உறுதியுடன் மொழிபெயர்க்க முடியவில்லை. கீழே உள்ள விவரங்களை உறுதிப்படுத்தவும்.",
        "follow_up_intro": "துல்லியமாக மதிப்பிட, தயவுசெய்து தெளிவுபடுத்துங்கள்:",
    },
}


def detect_language(text: str) -> tuple[str, float, str]:
    """Detect primary language from Unicode script distribution."""
    if not text or not text.strip():
        return "en", 0.0, LANGUAGE_NAMES["en"]

    counts = {
        "te": len(re.findall(r"[\u0C00-\u0C7F]", text)),
        "hi": len(re.findall(r"[\u0900-\u097F]", text)),
        "ta": len(re.findall(r"[\u0B80-\u0BFF]", text)),
        "en": len(re.findall(r"[A-Za-z]", text)),
        "other": len(
            re.findall(
                r"[\u0600-\u06FF\u0400-\u04FF\u3040-\u30FF\u4E00-\u9FFF\uAC00-\uD7AF\u0980-\u09FF\u0C80-\u0CFF\u0D00-\u0D7F]",
                text,
            )
        ),
    }
    total = sum(counts.values())
    if total == 0:
        if re.search(r"[^\x00-\x7F]", text):
            return "other", 0.5, LANGUAGE_NAMES["other"]
        return "en", 0.5, LANGUAGE_NAMES["en"]

    non_en = {k: v for k, v in counts.items() if k != "en" and v > 0}
    if non_en:
        top_lang = max(non_en, key=lambda k: non_en[k])
        ratio = non_en[top_lang] / total
        if counts["en"] > 0 and ratio < 0.70 and (counts["en"] / total) > 0.25:
            return top_lang, round(max(0.55, ratio), 2), f"{LANGUAGE_NAMES.get(top_lang, 'Other')} (Mixed)"
        return top_lang, round(min(0.99, max(0.65, ratio + 0.15)), 2), LANGUAGE_NAMES.get(top_lang, "Other")

    return "en", 0.96, LANGUAGE_NAMES["en"]


def normalize_to_english(text: str, source_lang: str) -> tuple[str, bool, str]:
    """Normalize user text into English using configured LLM or deterministic lexicon."""
    cleaned = re.sub(r"\s+", " ", (text or "").strip())
    if not cleaned:
        return "", True, "empty"

    if source_lang == "en":
        return cleaned, False, "native_english"

    model, provider = _get_chat_model()
    if model is not None:
        try:
            resp = model.invoke(
                [
                    SystemMessage(
                        content=(
                            "Translate the user's cybersecurity incident report accurately into concise English. "
                            "Do not add or invent IP addresses, hostnames, or technical details not present."
                        )
                    ),
                    HumanMessage(content=cleaned),
                ]
            )
            translated = getattr(resp, "content", "")
            if isinstance(translated, str) and translated.strip():
                return translated.strip(), False, f"llm:{provider}"
        except Exception as exc:
            logger.warning("LLM translation failed (%s): %s", provider, sanitize_exception(exc))

    # Deterministic lexicon normalization fallback
    normalized = cleaned
    matched_terms = 0
    for src_phrase, en_phrase in MULTILINGUAL_LEXICON:
        if src_phrase in normalized:
            normalized = normalized.replace(src_phrase, f" {en_phrase} ")
            matched_terms += 1

    # Preserve embedded ASCII tokens (IPs, URLs, English technical words like DDoS, SQL, MFA)
    ascii_tokens = re.findall(r"[A-Za-z0-9_.:/\-]+", normalized)
    normalized_en = re.sub(r"\s+", " ", " ".join(ascii_tokens)).strip()

    # Check how much non-ASCII script remains untranslated
    leftover_non_ascii = len(re.findall(r"[^\x00-\x7F\s]", normalized))
    total_chars = max(1, len(re.sub(r"\s+", "", cleaned)))
    uncertain = (matched_terms == 0 and (len(normalized_en) < 8 or leftover_non_ascii > 0)) or (
        leftover_non_ascii / total_chars > 0.65
    )
    if not normalized_en:
        normalized_en = cleaned
        uncertain = True

    return normalized_en, bool(uncertain), "deterministic_lexicon"


def localize_response_summary(
    english_summary: str,
    target_lang: str,
    translation_uncertain: bool,
) -> tuple[str, dict[str, str]]:
    """Return localized headers and optional LLM-translated summary without losing English clarity."""
    headers = LOCALIZED_HEADERS.get(target_lang, LOCALIZED_HEADERS["en"])
    if target_lang == "en":
        return english_summary, headers

    model, provider = _get_chat_model()
    if model is not None and target_lang in LANGUAGE_NAMES:
        try:
            resp = model.invoke(
                [
                    SystemMessage(
                        content=(
                            f"Translate this cybersecurity guidance clearly into {LANGUAGE_NAMES[target_lang]}. "
                            "Keep technical terms accurate and never invent actions or IP addresses."
                        )
                    ),
                    HumanMessage(content=english_summary),
                ]
            )
            out = getattr(resp, "content", "")
            if isinstance(out, str) and out.strip():
                return out.strip(), headers
        except Exception as exc:
            logger.warning("LLM response localization failed (%s): %s", provider, sanitize_exception(exc))

    # Offline fallback: prepend localized header/note + clear English guidance
    prefix = headers["summary_prefix"]
    if translation_uncertain:
        return f"{prefix}: {english_summary}\n\n{headers['uncertain_note']}", headers
    return f"{prefix}: {english_summary}", headers
