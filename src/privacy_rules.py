EMPTY_VALUES = {"", "null", "nan", "none", "-", "n/a"}

REGEX_PATTERNS = {
    "IBAN": r"\b[Rr][Oo]\d{2}(?:\s?[A-Za-z0-9]){20}\b",
    "CNP": r"(?<!\d)[1-8]\d{12}(?!\d)",
    "CARD": r"(?<![A-Za-z0-9])\d{4}(?:[\s-]?\d{4,6}){1,3}(?:[\s-]?\d{1,5})?(?![A-Za-z0-9])",
    "ID_SERIES": r"\b[A-Za-z]{2}\s?\d{6}\b",
    "EMAIL": r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b",
    "IP": r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
    "PHONE": r"(?<!\d)(?:\+40\s*\(?0?\)?|0040\s*\(?0?\)?|0)?\s*[237]\d{1,2}[\s.-]?\d{3}[\s.-]?\d{3,4}(?!\d)",
}

COLUMN_KEYWORDS = {
    "EMAIL": ["email", "mail"],
    "PHONE": ["telefon", "mobil", "tel"],
    "CNP": ["cnp"],
    "ID_SERIES": ["serie_ci", "buletin", "serie"],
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
    "SUSPICIOUS_HEADER",
}