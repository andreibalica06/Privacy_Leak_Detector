import re
from privacy_rules import CATEGORIES_TO_MASK
from regex_detector import is_empty_cell, find_regex_spans_in_text
from nlp_detector import get_nlp, extract_spans_from_doc

FULL_MASK = "********"


def mask_email(email):
    if "@" not in email:
        return FULL_MASK
    user, domain = email.split("@", 1)
    if not user:
        return FULL_MASK
    visible = user[:3] if len(user) >= 3 else user[0]
    return f"{visible}***@{domain}"


def mask_cnp(cnp):
    if len(cnp) < 5:
        return FULL_MASK
    return f"{cnp[0]}{'*' * (len(cnp) - 4)}{cnp[-3:]}"


def mask_id_series(series):
    compact = re.sub(r"\s+", "", series).upper()
    if len(compact) < 3:
        return FULL_MASK
    return f"{compact[:2]}{'*' * (len(compact) - 2)}"


def mask_iban(iban_raw):
    iban = re.sub(r"\s+", "", iban_raw).upper()
    if len(iban) < 9:
        return FULL_MASK
    return f"{iban[:4]}{'*' * (len(iban) - 8)}{iban[-4:]}"


def mask_card(card_raw):
    digits = re.sub(r"[\s-]", "", card_raw)
    if len(digits) < 11:
        return FULL_MASK
    hidden_len = max(4, len(digits) - 10)
    return f"{digits[:6]}{'*' * hidden_len}{digits[-4:]}"


def mask_phone(phone_raw):
    compact = re.sub(r"[\s.-]+", "", phone_raw.strip())
    if len(compact) < 7:
        return FULL_MASK
    hidden_len = max(4, len(compact) - 6)
    return f"{compact[:4]}{'*' * hidden_len}{compact[-2:]}"


def mask_ip(ip_raw):
    parts = ip_raw.split(".")
    if len(parts) != 4:
        return FULL_MASK
    return f"{parts[0]}.{parts[1]}.{parts[2]}.***"


def mask_name(text):
    parts = [p for p in text.split() if p]
    if not parts:
        return FULL_MASK
    return " ".join(f"{part[0]}{'*' * (len(part) - 1)}" for part in parts)


def mask_birth_date(text):
    iso_match = re.fullmatch(r"(\d{4})([./-])\d{2}\2\d{2}", text)
    if iso_match:
        year, sep = iso_match.groups()
        return f"{year}{sep}**{sep}**"

    eu_match = re.fullmatch(r"\d{2}([./-])\d{2}\1(\d{4})", text)
    if eu_match:
        sep, year = eu_match.groups()
        return f"**{sep}**{sep}{year}"

    return "****-**-**"


MASK_FUNCTIONS = {
    "IBAN": mask_iban,
    "CARD": mask_card,
    "CNP": mask_cnp,
    "ID_SERIES": mask_id_series,
    "EMAIL": mask_email,
    "IP": mask_ip,
    "PHONE": mask_phone,
}


def safe_mask(mask_fn, raw_value):
    try:
        return mask_fn(raw_value)
    except Exception:
        return FULL_MASK


def mask_cell_regex(value, col_info, categories_to_mask=CATEGORIES_TO_MASK):
    if is_empty_cell(value):
        return value

    text = str(value).strip()

    if col_info.get("suspicious_header") and "SUSPICIOUS_HEADER" in categories_to_mask:
        return FULL_MASK

    if col_info.get("nlp_name_mode") == "full_column" and "NAME" in categories_to_mask:
        return safe_mask(mask_name, text)

    if col_info.get("nlp_birth_date_mode") == "full_column" and "BIRTH_DATE" in categories_to_mask:
        return safe_mask(mask_birth_date, text)

    column_hint = col_info.get("column_hint")
    spans = find_regex_spans_in_text(text, column_hint=column_hint)

    for start, end, category, raw_val in sorted(spans, key=lambda x: x[0], reverse=True):
        if category not in categories_to_mask:
            continue
        mask_fn = MASK_FUNCTIONS.get(category)
        if mask_fn is not None:
            text = text[:start] + safe_mask(mask_fn, raw_val) + text[end:]

    return text


def apply_nlp_spans_to_series(series, need_name_spans, need_birth_date_spans):
    values = series.tolist()
    non_empty_indices = [i for i, v in enumerate(values) if not is_empty_cell(v)]
    texts = [str(values[i]).strip() for i in non_empty_indices]

    for idx, doc in zip(non_empty_indices, get_nlp().pipe(texts, batch_size=256)):
        text = doc.text
        spans = extract_spans_from_doc(doc)
        for start, end, category, raw_val in sorted(spans, key=lambda x: x[0], reverse=True):
            if category == "NAME" and need_name_spans:
                replacement = safe_mask(mask_name, raw_val)
            elif category == "BIRTH_DATE" and need_birth_date_spans:
                replacement = safe_mask(mask_birth_date, raw_val)
            else:
                continue
            text = text[:start] + replacement + text[end:]
        values[idx] = text

    return values


def anonymize_dataframe(df, audit_report, categories_to_mask=CATEGORIES_TO_MASK):
    masked_df = df.copy()

    for col, info in audit_report.items():
        if not info["has_sensitive_data"]:
            continue

        masked_df[col] = masked_df[col].apply(
            lambda val: mask_cell_regex(val, info, categories_to_mask)
        )

        need_name_spans = info.get("nlp_name_mode") == "spans" and "NAME" in categories_to_mask
        need_birth_date_spans = (
            info.get("nlp_birth_date_mode") == "spans" and "BIRTH_DATE" in categories_to_mask
        )

        if need_name_spans or need_birth_date_spans:
            masked_df[col] = apply_nlp_spans_to_series(
                masked_df[col], need_name_spans, need_birth_date_spans
            )

    return masked_df