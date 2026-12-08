import os
import pandas as pd
from privacy_rules import CATEGORIES_TO_MASK
from regex_detector import analyze_dataframe
from data_masker import anonymize_dataframe


def print_audit_report(audit_report, categories_to_mask):
    print("\n=== PRIVACY LEAK AUDIT REPORT ===\n")
    print(f"Active mask policy: {sorted(categories_to_mask)}\n")

    for col, info in audit_report.items():
        if not info["has_sensitive_data"]:
            continue
        flag = " [HIDDEN LEAK!]" if info["hidden_leak"] else ""
        print(f"Column: {col:<15} | Found: {info['counts']}{flag}")

    print("\n=================================\n")


def main():
    input_path = "datasets/synthetic_customers.csv"
    output_path = "datasets/masked_customers.csv"

    df = pd.read_csv(input_path, dtype=str, keep_default_na=False)
    audit_report = analyze_dataframe(df)

    print_audit_report(audit_report, CATEGORIES_TO_MASK)

    masked_df = anonymize_dataframe(df, audit_report, CATEGORIES_TO_MASK)
    os.makedirs("datasets", exist_ok=True)
    masked_df.to_csv(output_path, index=False)
    print(f"Saved masked dataset to: {output_path}")


if __name__ == "__main__":
    main()