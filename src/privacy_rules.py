EMPTY_VALUES = {"", "null", "nan", "none", "-", "n/a"}

REGEX_PATTERNS = {
    "IBAN": r"\bRO\d{2}[A-Z]{4}[A-Z0-9]{16}\b",
    "CARD": r"(?<![A-Z0-9])\d{4}(?:[\s-]?\d{4}){2,3}(?:[\s-]?\d{1,4})?(?![A-Z0-9])",
    "CNP": r"(?<!\d)[1-8]\d{12}(?!\d)",
    "ID_SERIES": r"\b[A-Z]{2}\d{6}\b",
    "EMAIL": r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b",
    "IP": r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
    "PHONE": r"(?<!\d)(?:\+40\s*\(?0?\)?|0)\s*[237]\d{1,2}[\s.-]?\d{3}[\s.-]?\d{3,4}(?!\d)",
}

COLUMN_KEYWORDS = {
    "NAME": ["nume", "prenume", "client"],
    "BIRTH_DATE": ["data_nasterii", "nasterii"],
    "EMAIL": ["email", "mail"],
    "PHONE": ["telefon", "mobil"],
    "CNP": ["cnp"],
    "ID_SERIES": ["serie_ci", "buletin"],
    "IBAN": ["iban", "cont"],
    "CARD": ["card"],
    "IP": ["ip"],
}

CATEGORIES_TO_MASK = {
    "NAME",
    "BIRTH_DATE",
    "EMAIL",
    "PHONE",
    "CNP",
    "ID_SERIES",
    "IBAN",
    "CARD",
    "IP",
}