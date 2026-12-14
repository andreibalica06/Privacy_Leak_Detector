import re
import unicodedata
from datetime import datetime
import spacy
from privacy_rules import SUSPICIOUS_KEYWORDS

nlp = spacy.load("ro_core_news_md", disable=["tagger", "parser", "attribute_ruler", "lemmatizer"])

DATE_PATTERN = r"\b(?:\d{4}-\d{2}-\d{2}|\d{2}[./-]\d{2}[./-]\d{4})\b"
BIRTH_CONTEXT = ("nasterii", "nascut", "data nasterii")
SUSPICIOUS_ANCHORS = [nlp(kw) for kw in SUSPICIOUS_KEYWORDS]

EXPECTED_NAME_HEADERS = {"nume", "prenume", "client"}
NON_PERSON_QUALIFIERS = {"oras", "produs", "firma", "companie", "fisier", "strada", "judet", "tara"}
EXPECTED_BIRTH_DATE_HEADERS = {"data_nasterii", "nasterii"}
PERSON_NAME_REGEX = re.compile(r"^[a-zA-Z-]+(?:\s+[a-zA-Z-]+)*$")

NAME_PREFIX_STOPWORDS = {
    "clientul",
    "clienta",
    "client",
    "domnul",
    "doamna",
    "dl",
    "dna",
    "utilizatorul",
    "utilizator",
    "persoana",
    "pacientul",
    "pacienta",
    "angajatul",
    "angajata",
}


def to_ascii(text):
    return unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode("ascii")


def trim_name_prefix(start_char, end_char, text):
    while text:
        match = re.match(r"^(\S+)(\s+)", text)
        if not match:
            if to_ascii(text.lower()) in NAME_PREFIX_STOPWORDS:
                return end_char, end_char, ""
            break
        word, spaces = match.group(1), match.group(2)
        if to_ascii(word.lower()) in NAME_PREFIX_STOPWORDS:
            offset = len(word) + len(spaces)
            start_char += offset
            text = text[offset:]
        else:
            break
    return start_char, end_char, text


def is_valid_person_name(text):
    cleaned = to_ascii(text.strip())
    if len(cleaned) < 3 or cleaned.isupper():
        return False
    return bool(PERSON_NAME_REGEX.fullmatch(cleaned))


def is_expected_name_header(column_name):
    tokens = set(re.split(r"[_\-\s]+", to_ascii(column_name.lower())))
    if tokens & NON_PERSON_QUALIFIERS:
        return False
    return bool(tokens & EXPECTED_NAME_HEADERS)


def is_explicit_non_person_header(column_name):
    tokens = [t for t in re.split(r"[_\-\s]+", to_ascii(column_name.lower())) if t]
    return len(tokens) >= 2 and bool(set(tokens) & NON_PERSON_QUALIFIERS)


def is_expected_birth_date_header(column_name):
    col_lower = to_ascii(column_name.lower())
    return any(kw in col_lower for kw in EXPECTED_BIRTH_DATE_HEADERS)


def is_suspicious_header_nlp(column_name, threshold=0.52):
    col_clean = re.sub(r"[_\-]+", " ", to_ascii(column_name.lower())).strip()
    if not col_clean or col_clean.startswith("id "):
        return False

    if any(kw in col_clean for kw in SUSPICIOUS_KEYWORDS):
        return True

    col_doc = nlp(col_clean)
    candidates = [col_doc] + [tok for tok in col_doc if len(tok.text) >= 4]

    for cand in candidates:
        if not cand.has_vector:
            continue
        for anchor in SUSPICIOUS_ANCHORS:
            if anchor.has_vector and cand.similarity(anchor) >= threshold:
                return True

    return False


def extract_spans_from_doc(doc):
    spans = []

    for ent in doc.ents:
        if ent.label_ in {"PERSON", "PER"}:
            start, end, clean_text = trim_name_prefix(ent.start_char, ent.end_char, ent.text)
            if is_valid_person_name(clean_text):
                spans.append((start, end, "NAME", clean_text))

    text = doc.text
    text_lower = to_ascii(text.lower())
    for match in re.finditer(DATE_PATTERN, text):
        start, end = match.span()
        window = text_lower[max(0, start - 40) : min(len(text_lower), end + 35)]
        if any(kw in window for kw in BIRTH_CONTEXT):
            spans.append((start, end, "BIRTH_DATE", match.group(0)))

    return spans


def find_nlp_spans(text):
    return extract_spans_from_doc(nlp(text))


def analyze_column_nlp(column_name, non_empty_values, skip_nlp=False):
    valid_cells = len(non_empty_values)
    result = {
        "name_count": 0,
        "name_mode": None,
        "birth_date_count": 0,
        "birth_date_mode": None,
    }
    if valid_cells == 0:
        return result

    current_year = datetime.now().year
    birth_date_col_hits = 0
    for text in non_empty_values:
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", text):
            year = int(text[:4])
            if 1920 <= year <= current_year - 18:
                birth_date_col_hits += 1

    if birth_date_col_hits / valid_cells > 0.50:
        result["birth_date_count"] = valid_cells
        result["birth_date_mode"] = "full_column"
        return result

    text_birth_date_hits = 0
    for text in non_empty_values:
        text_lower = to_ascii(text.lower())
        for match in re.finditer(DATE_PATTERN, text):
            start, end = match.span()
            window = text_lower[max(0, start - 40) : min(len(text_lower), end + 35)]
            if any(kw in window for kw in BIRTH_CONTEXT):
                text_birth_date_hits += 1
                break
    if text_birth_date_hits > 0:
        result["birth_date_count"] = text_birth_date_hits
        result["birth_date_mode"] = "spans"

    if skip_nlp or is_explicit_non_person_header(column_name):
        return result

    text_candidates = [v for v in non_empty_values if re.search(r"[a-zA-Z]{2,}", to_ascii(v)) and not v.isdigit()]
    if not text_candidates:
        return result

    sample = text_candidates[:300]
    person_hits = 0
    for doc in nlp.pipe(sample, batch_size=256):
        found_person = False
        for ent in doc.ents:
            if ent.label_ in {"PERSON", "PER"}:
                _, _, clean_text = trim_name_prefix(ent.start_char, ent.end_char, ent.text)
                if is_valid_person_name(clean_text):
                    found_person = True
                    break
        if found_person:
            person_hits += 1

    person_ratio = person_hits / len(sample)
    if person_ratio >= 0.30 or (is_expected_name_header(column_name) and person_hits > 0):
        result["name_count"] = valid_cells
        result["name_mode"] = "full_column"
    elif person_ratio >= 0.05:
        result["name_count"] = max(1, int(person_ratio * valid_cells))
        result["name_mode"] = "spans"

    return result