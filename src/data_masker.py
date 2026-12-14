import re
from privacy_rules import REGEX_PATTERNS, CATEGORIES_TO_MASK
from regex_detector import is_empty_cell
from validators import is_valid_match
from nlp_detector import nlp, extract_spans_from_doc


def mask_email(match):
    email = match.group(0)
    user, domain = email.split("@", 1)
    visible = user[:3] if len(user) >= 3 else user[0]
    return f"{visible}***@{domain}"


def mask_cnp(match):
    cnp = match.group(0)
    return f"{cnp[0]}*********{cnp[-3:]}"


def mask_id_series(match):
    series = match.group(0)
    return f"{series[:2]}******"


def mask_iban(match):
    iban = re.sub(r"\s+", "", match.group(0))
    return f"{iban[:4]}{'*' * (len(iban) - 8)}{iban[-4:]}"


def mask_card(match):
    digits = re.sub(r"[\s-]", "", match.group(0))
    hidden_len = max(4, len(digits) - 10)
    return f"{digits[:6]}{'*' * hidden_len}{digits[-4:]}"


def mask_phone(match):
    phone = match.group(0).strip()
    hidden_len = max(4, len(phone) - 6)
    return f"{phone[:4]}{'*' * hidden_len}{phone[-2:]}"


def mask_ip(match):
    parts = match.group(0).split(".")
    return f"{parts[0]}.{parts[1]}.{parts[2]}.***"


def mask_name(text):
    parts = text.split()
    return " ".join(f"{part[0]}{'*' * (len(part) - 1)}" for part in parts)


def mask_birth_date(text):
    if len(text) >= 4 and text[:4].isdigit():
        return f"{text[:4]}-**-**"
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


def mask_cell_regex(value, col_info, categories_to_mask=CATEGORIES_TO_MASK):
    if is_empty_cell(value):
        return value

    text = str(value).strip()

    if col_info.get("suspicious_header"):
        return "********"

    if col_info.get("nlp_name_mode") == "full_column" and "NAME" in categories_to_mask:
        return mask_name(text)

    if col_info.get("nlp_birth_date_mode") == "full_column" and "BIRTH_DATE" in categories_to_mask:
        return mask_birth_date(text)

    column_hint = col_info.get("column_hint")
    ordered_categories = list(REGEX_PATTERNS.keys())
    if column_hint in REGEX_PATTERNS:
        ordered_categories.remove(column_hint)
        ordered_categories.insert(0, column_hint)

    for category in ordered_categories:
        if category not in categories_to_mask:
            continue
        pattern = REGEX_PATTERNS[category]
        mask_fn = MASK_FUNCTIONS[category]
        strict = column_hint != category
        text = re.sub(
            pattern,
            lambda m: mask_fn(m) if is_valid_match(category, m.group(0), strict=strict) else m.group(0),
            text,
        )

    return text


def apply_nlp_spans_to_series(series, need_name_spans, need_birth_date_spans):
    values = series.tolist()
    non_empty_indices = [i for i, v in enumerate(values) if not is_empty_cell(v)]
    texts = [str(values[i]).strip() for i in non_empty_indices]

    for idx, doc in zip(non_empty_indices, nlp.pipe(texts, batch_size=256)):
        text = doc.text
        spans = extract_spans_from_doc(doc)
        for start, end, category, raw_val in sorted(spans, key=lambda x: x[0], reverse=True):
            if category == "NAME" and need_name_spans:
                replacement = mask_name(raw_val)
            elif category == "BIRTH_DATE" and need_birth_date_spans:
                replacement = mask_birth_date(raw_val)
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
        need_birth_date_spans = info.get("nlp_birth_date_mode") == "spans" and "BIRTH_DATE" in categories_to_mask

        if need_name_spans or need_birth_date_spans:
            masked_df[col] = apply_nlp_spans_to_series(
                masked_df[col], need_name_spans, need_birth_date_spans
            )

    return masked_df