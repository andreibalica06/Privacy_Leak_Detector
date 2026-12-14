import re
import pandas as pd
from privacy_rules import EMPTY_VALUES, REGEX_PATTERNS, COLUMN_KEYWORDS
from validators import is_valid_match
from nlp_detector import (
    is_expected_name_header,
    is_expected_birth_date_header,
    is_suspicious_header_nlp,
    analyze_column_nlp,
)


def is_empty_cell(value):
    if pd.isna(value):
        return True
    return str(value).strip().lower() in EMPTY_VALUES


def check_column_name(column_name):
    col_lower = column_name.lower()
    if col_lower.startswith("id_"):
        return None
    for category, keywords in COLUMN_KEYWORDS.items():
        if any(kw in col_lower for kw in keywords):
            return category
    return None


def find_patterns_in_text(text, column_hint=None):
    matched_categories = set()
    claimed_spans = []

    ordered_categories = list(REGEX_PATTERNS.keys())
    if column_hint in REGEX_PATTERNS:
        ordered_categories.remove(column_hint)
        ordered_categories.insert(0, column_hint)

    for category in ordered_categories:
        pattern = REGEX_PATTERNS[category]
        strict = column_hint != category
        for match in re.finditer(pattern, text):
            start, end = match.span()
            if any(not (end <= s or start >= e) for s, e in claimed_spans):
                continue
            if is_valid_match(category, match.group(0), strict=strict):
                matched_categories.add(category)
                claimed_spans.append((start, end))

    return matched_categories


def analyze_dataframe(df):
    audit_report = {}

    for col in df.columns:
        column_hint = check_column_name(col)
        category_counts = {}

        non_empty_values = [str(v).strip() for v in df[col] if not is_empty_cell(v)]
        valid_cells = len(non_empty_values)

        for text in non_empty_values:
            found_in_cell = find_patterns_in_text(text, column_hint)
            for category in found_in_cell:
                category_counts[category] = category_counts.get(category, 0) + 1

        has_fixed_format = bool(column_hint) or (
            valid_cells > 0 and sum(category_counts.values()) > valid_cells * 0.5
        )
        nlp_info = analyze_column_nlp(col, non_empty_values, skip_nlp=has_fixed_format)

        if nlp_info["name_count"] > 0:
            category_counts["NAME"] = nlp_info["name_count"]
            if column_hint is None and is_expected_name_header(col):
                column_hint = "NAME"

        if nlp_info["birth_date_count"] > 0:
            category_counts["BIRTH_DATE"] = nlp_info["birth_date_count"]
            if column_hint is None and is_expected_birth_date_header(col):
                column_hint = "BIRTH_DATE"

        suspicious_header = False if column_hint else is_suspicious_header_nlp(col)

        detected_categories = list(category_counts.keys())
        has_sensitive_data = bool(detected_categories) or suspicious_header
        is_hidden_leak = bool(detected_categories) and (
            column_hint is None or any(cat != column_hint for cat in detected_categories)
        )

        audit_report[col] = {
            "column_hint": column_hint,
            "suspicious_header": suspicious_header,
            "detected_categories": detected_categories,
            "counts": category_counts,
            "valid_cells": valid_cells,
            "has_sensitive_data": has_sensitive_data,
            "hidden_leak": is_hidden_leak,
            "nlp_name_mode": nlp_info["name_mode"],
            "nlp_birth_date_mode": nlp_info["birth_date_mode"],
        }

    return audit_report