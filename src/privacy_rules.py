EMPTY_VALUES = {"", "null", "nan", "none", "-", "n/a"}

REGEX_PATTERNS = {
    "IBAN": r"\bRO\d{2}[A-Z]{4}[A-Z0-9]{16}\b",
    "CNP": r"(?<!\d)[1-8]\d{12}(?!\d)",
    "CARD": r"(?<![A-Z0-9])\d{4}(?:[\s-]?\d{4}){1,3}(?:[\s-]?\d{1,4})?(?![A-Z0-9])",
    "ID_SERIES": r"\b[A-Z]{2}\d{6}\b",
    "EMAIL": r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b",
    "IP": r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
    "PHONE": r"(?<!\d)(?:\+40\s*\(?0?\)?|0)\s*[237]\d{1,2}[\s.-]?\d{3}[\s.-]?\d{3,4}(?!\d)",
}

COLUMN_KEYWORDS = {
    "EMAIL": ["email", "mail"],
    "PHONE": ["telefon", "mobil"],
    "CNP": ["cnp"],
    "ID_SERIES": ["serie_ci", "buletin"],
    "IBAN": ["iban", "cont"],
    "CARD": ["card"],
    "IP": ["ip"],
}

SUSPICIOUS_KEYWORDS = [
    "parola",
    "password",
    "secret",
    "token",
    "salariu",
    "remuneratie",
    "venit",
    "diagnostic",
    "boala",
]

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