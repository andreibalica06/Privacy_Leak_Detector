import re

VALID_COUNTY_CODES = set(range(1, 47)) | {51, 52}
DAYS_IN_MONTH = {
    1: 31, 2: 29, 3: 31, 4: 30, 5: 31, 6: 30,
    7: 31, 8: 31, 9: 30, 10: 31, 11: 30, 12: 31,
}


def is_valid_card(value, strict=True):
    digits = re.sub(r"[\s-]", "", value)
    if not digits.isdigit():
        return False

    if not strict:
        return 11 <= len(digits) <= 19

    if not (12 <= len(digits) <= 19):
        return False
    if digits[0] not in "1234568":
        return False

    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        num = int(ch)
        if idx % 2 == 1:
            num *= 2
            if num > 9:
                num -= 9
        total += num

    return total % 10 == 0


def is_valid_cnp(value, strict=True):
    if not value.isdigit() or len(value) != 13:
        return False
    if value[0] not in "12345678":
        return False

    month = int(value[3:5])
    day = int(value[5:7])
    county = int(value[7:9])

    if month not in DAYS_IN_MONTH or not (1 <= day <= DAYS_IN_MONTH[month]):
        return False
    if county not in VALID_COUNTY_CODES:
        return False

    control_key = "279146358279"
    checksum = sum(int(value[i]) * int(control_key[i]) for i in range(12)) % 11
    expected_digit = 1 if checksum == 10 else checksum

    return int(value[12]) == expected_digit


def is_valid_iban(value, strict=True):
    iban = re.sub(r"\s+", "", value).upper()
    if len(iban) != 24 or not iban.startswith("RO"):
        return False
    if not iban[4:8].isalpha() or not iban[8:].isalnum():
        return False

    rearranged = iban[4:] + iban[:4]
    numeric_str = "".join(
        str(ord(ch) - 55) if ch.isalpha() else ch for ch in rearranged
    )
    return int(numeric_str) % 97 == 1


def is_valid_ip(value, strict=True):
    parts = value.split(".")
    if len(parts) != 4:
        return False
    for part in parts:
        if not part.isdigit():
            return False
        if len(part) > 1 and part.startswith("0"):
            return False
        if not (0 <= int(part) <= 255):
            return False
    return True


def is_valid_phone(value, strict=True):
    cleaned = re.sub(r"[\s.()-]", "", value.strip())
    if cleaned.startswith("+40"):
        national = cleaned[3:]
    elif cleaned.startswith("0040"):
        national = cleaned[4:]
    else:
        national = cleaned

    if national.startswith("0"):
        national = national[1:]
    elif strict:
        # In free text, require an explicit leading 0 or +40/0040 prefix
        return False

    return len(national) == 9 and national.isdigit() and national[0] in "237"


def is_valid_id_series(value, strict=True):
    if strict:
        return bool(re.fullmatch(r"[A-Z]{2}\d{6}", value))
    compact = re.sub(r"\s+", "", value)
    return bool(re.fullmatch(r"[A-Za-z]{2}\d{6}", compact))


VALIDATORS = {
    "CARD": is_valid_card,
    "CNP": is_valid_cnp,
    "IBAN": is_valid_iban,
    "IP": is_valid_ip,
    "PHONE": is_valid_phone,
    "ID_SERIES": is_valid_id_series,
}


def is_valid_match(category, text, strict=True):
    validator = VALIDATORS.get(category)
    if validator is None:
        return True
    return validator(text, strict=strict)