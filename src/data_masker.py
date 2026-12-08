import re
from privacy_rules import REGEX_PATTERNS, CATEGORIES_TO_MASK
from regex_detector import is_empty_cell
from validators import is_valid_match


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
    return f"{digits[:6]}{'*' * (len(digits) - 10)}{digits[-4:]}"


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


def mask_cell_value(value, column_hint=None, categories_to_mask=CATEGORIES_TO_MASK):
    if is_empty_cell(value):
        return value

    text = str(value).strip()

    if column_hint == "NAME" and "NAME" in categories_to_mask:
        return mask_name(text)
    if column_hint == "BIRTH_DATE" and "BIRTH_DATE" in categories_to_mask:
        return mask_birth_date(text)

    ordered_categories = list(REGEX_PATTERNS.keys())
    if column_hint in REGEX_PATTERNS:
        ordered_categories.remove(column_hint)
        ordered_categories.insert(0, column_hint)

    for category in ordered_categories:
        if category not in categories_to_mask:
            continue
        pattern = REGEX_PATTERNS[category]
        mask_fn = MASK_FUNCTIONS[category]
        text = re.sub(
            pattern,
            lambda m: mask_fn(m) if is_valid_match(category, m.group(0)) else m.group(0),
            text,
        )

    return text


def anonymize_dataframe(df, audit_report, categories_to_mask=CATEGORIES_TO_MASK):
    masked_df = df.copy()

    for col, info in audit_report.items():
        if not info["has_sensitive_data"]:
            continue
        hint = info["column_hint"]
        masked_df[col] = masked_df[col].apply(
            lambda val: mask_cell_value(val, hint, categories_to_mask)
        )

    return masked_df