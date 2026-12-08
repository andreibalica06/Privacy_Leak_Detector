import re
import pandas as pd
from privacy_rules import EMPTY_VALUES, REGEX_PATTERNS, COLUMN_KEYWORDS
from validators import is_valid_match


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
        for match in re.finditer(pattern, text):
            start, end = match.span()
            if any(not (end <= s or start >= e) for s, e in claimed_spans):
                continue
            if is_valid_match(category, match.group(0)):
                matched_categories.add(category)
                claimed_spans.append((start, end))

    return matched_categories


def analyze_dataframe(df):
    audit_report = {}

    for col in df.columns:
        column_hint = check_column_name(col)
        category_counts = {}
        valid_cells = 0

        for val in df[col]:
            if is_empty_cell(val):
                continue

            valid_cells += 1
            text = str(val).strip()
            found_in_cell = find_patterns_in_text(text, column_hint)

            if not found_in_cell and column_hint in {"NAME", "BIRTH_DATE"}:
                found_in_cell.add(column_hint)

            for category in found_in_cell:
                category_counts[category] = category_counts.get(category, 0) + 1

        detected_categories = list(category_counts.keys())
        has_sensitive_data = bool(detected_categories)
        is_hidden_leak = has_sensitive_data and (
            column_hint is None or any(cat != column_hint for cat in detected_categories)
        )

        audit_report[col] = {
            "column_hint": column_hint,
            "detected_categories": detected_categories,
            "counts": category_counts,
            "valid_cells": valid_cells,
            "has_sensitive_data": has_sensitive_data,
            "hidden_leak": is_hidden_leak,
        }

    return audit_report