from __future__ import annotations

import io
import queue
import sys
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

import pandas as pd
from tkinterdnd2 import DND_FILES, TkinterDnD


ROOT_DIR = Path(__file__).resolve().parent
SRC_DIR = ROOT_DIR / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from privacy_rules import CATEGORIES_TO_MASK


def read_csv_file(path: Path) -> pd.DataFrame:
    raw_bytes = path.read_bytes()
    last_error = None

    for encoding in ("utf-8-sig", "cp1250"):
        try:
            return pd.read_csv(
                io.BytesIO(raw_bytes),
                sep=None,
                engine="python",
                dtype=str,
                keep_default_na=False,
                encoding=encoding,
            )
        except (UnicodeDecodeError, pd.errors.ParserError, pd.errors.EmptyDataError) as exc:
            last_error = exc

    raise ValueError(f"Could not read the CSV: {last_error}")


def format_audit_report(audit_report: dict) -> str:
    rows = []

    for column, info in audit_report.items():
        counts = info.get("counts") or {}
        warning = "HIDDEN LEAK!" if info.get("hidden_leak") else ""

        if counts:
            for category, count in counts.items():
                rows.append((str(column), str(category), str(count), warning))
        else:
            rows.append((str(column), "—", "0", warning))

    column_width = max(
        len("Column"),
        max((len(row[0]) for row in rows), default=0),
    )
    category_width = max(
        len("Category"),
        max((len(row[1]) for row in rows), default=0),
    )
    count_width = max(
        len("Count"),
        max((len(row[2]) for row in rows), default=0),
    )

    header = (
        f"{'Column':<{column_width}} | "
        f"{'Category':<{category_width}} | "
        f"{'Count':>{count_width}} | Warning"
    )
    lines = [header, "-" * len(header)]

    for column, category, count, warning in rows:
        lines.append(
            f"{column:<{column_width}} | "
            f"{category:<{category_width}} | "
            f"{count:>{count_width}} | {warning}"
        )

    return "\n".join(lines)


class PrivacyLeakApp:
    def __init__(self) -> None:
        self.root = TkinterDnD.Tk()
        self.root.title("Privacy Leak Detector")
        self.root.geometry("820x680")
        self.root.minsize(680, 560)

        self.input_path: Path | None = None
        self.masked_df: pd.DataFrame | None = None
        self.audit_report: dict | None = None
        self.result_queue: queue.Queue = queue.Queue()
        self.category_vars = {
            category: tk.BooleanVar(value=True)
            for category in sorted(set(CATEGORIES_TO_MASK) | {"SUSPICIOUS_HEADER"})
        }

        self._build_ui()

    def _build_ui(self) -> None:
        outer = ttk.Frame(self.root, padding=22)
        outer.pack(fill="both", expand=True)

        ttk.Label(
            outer,
            text="Privacy Leak Detector",
        ).pack(anchor="w", pady=(4, 18))

        self.drop_area = tk.Label(
            outer,
            text="Drop a CSV file here\nor use the 'Choose CSV' button",
            relief="groove",
            borderwidth=2,
            height=5,
            background="#f4f7fb",
            foreground="#253858",
        )
        self.drop_area.pack(fill="x", pady=(0, 10))
        self.drop_area.drop_target_register(DND_FILES)
        self.drop_area.dnd_bind("<<Drop>>", self._on_drop)

        file_row = ttk.Frame(outer)
        file_row.pack(fill="x", pady=(0, 16))
        ttk.Button(file_row, text="Choose CSV", command=self._choose_file).pack(side="left")
        self.file_label = ttk.Label(file_row, text="No file selected")
        self.file_label.pack(side="left", padx=12)

        category_frame = ttk.LabelFrame(outer, text="Categories to mask", padding=12)
        category_frame.pack(fill="x", pady=(0, 14))
        for index, (category, variable) in enumerate(self.category_vars.items()):
            check = ttk.Checkbutton(category_frame, text=category, variable=variable)
            check.grid(row=index // 5, column=index % 5, sticky="w", padx=(0, 18), pady=3)

        button_row = ttk.Frame(outer)
        button_row.pack(fill="x", pady=(0, 12))
        self.run_button = ttk.Button(
            button_row,
            text="Analyze and mask",
            command=self._start_processing,
        )
        self.run_button.pack(side="left")
        self.save_button = ttk.Button(
            button_row,
            text="Save masked CSV",
            command=self._save_result,
            state="disabled",
        )
        self.save_button.pack(side="left", padx=10)
        self.save_audit_button = ttk.Button(
            button_row,
            text="Save audit CSV",
            command=self._save_audit_report,
            state="disabled",
        )
        self.save_audit_button.pack(side="left")

        self.status_var = tk.StringVar(value="Waiting for a CSV file.")
        ttk.Label(outer, textvariable=self.status_var).pack(anchor="w", pady=(0, 8))

        report_frame = ttk.LabelFrame(outer, text="Audit report", padding=8)
        report_frame.pack(fill="both", expand=True)
        self.report = tk.Text(report_frame, height=12, wrap="word", state="disabled")
        scrollbar = ttk.Scrollbar(report_frame, orient="vertical", command=self.report.yview)
        self.report.configure(yscrollcommand=scrollbar.set)
        self.report.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")

    def _choose_file(self) -> None:
        selected = filedialog.askopenfilename(
            title="Choose a CSV file",
            filetypes=[("CSV files", "*.csv"), ("All files", "*.*")],
        )
        if selected:
            self._set_file(Path(selected))

    def _on_drop(self, event) -> None:
        paths = self.root.tk.splitlist(event.data)
        if not paths:
            return
        if len(paths) > 1:
            messagebox.showwarning("One file at a time", "Choose or drop one CSV file at a time.")
            return
        self._set_file(Path(paths[0]))

    def _set_file(self, path: Path) -> None:
        if path.suffix.lower() != ".csv":
            messagebox.showerror("Unsupported file type", "Choose a file with the .csv extension.")
            return
        if not path.is_file():
            messagebox.showerror("File not found", "The selected path does not point to a valid file.")
            return

        self.input_path = path
        self.masked_df = None
        self.audit_report = None
        self.file_label.configure(text=path.name)
        self.status_var.set("File selected. Click 'Analyze and mask'.")
        self.save_button.configure(state="disabled")
        self.save_audit_button.configure(state="disabled")
        self._set_report("")

    def _start_processing(self) -> None:
        if self.input_path is None:
            messagebox.showinfo("Choose a CSV", "Select or drop a CSV file into the window.")
            return

        selected_categories = {
            category
            for category, variable in self.category_vars.items()
            if variable.get()
        }
        input_path = self.input_path

        self.run_button.configure(state="disabled")
        self.save_button.configure(state="disabled")
        self.save_audit_button.configure(state="disabled")
        self.status_var.set("Processing file...")
        self._set_report("")

        threading.Thread(
            target=self._process_file,
            args=(input_path, selected_categories),
            daemon=True,
        ).start()
        self.root.after(100, self._check_processing_result)

    def _process_file(self, input_path: Path, selected_categories: set[str]) -> None:
        try:
            from data_masker import anonymize_dataframe
            from regex_detector import analyze_dataframe

            source_df = read_csv_file(input_path)
            audit_report = analyze_dataframe(source_df)
            masked_df = anonymize_dataframe(source_df, audit_report, selected_categories)
            self.result_queue.put(("success", audit_report, masked_df))
        except Exception as exc:
            self.result_queue.put(("error", exc))

    def _check_processing_result(self) -> None:
        try:
            result = self.result_queue.get_nowait()
        except queue.Empty:
            self.root.after(100, self._check_processing_result)
            return

        self.run_button.configure(state="normal")

        if result[0] == "error":
            self.status_var.set("Processing failed.")
            messagebox.showerror("Processing error", str(result[1]))
            return

        _, self.audit_report, self.masked_df = result
        audit_report = self.audit_report
        report_text = format_audit_report(audit_report)
        report_text += f"\n\nRows processed: {len(self.masked_df)}"
        self._set_report(report_text)
        self.status_var.set("Done. Choose where to save the masked CSV.")
        self.save_button.configure(state="normal")
        self.save_audit_button.configure(state="normal")

    def _save_result(self) -> None:
        if self.masked_df is None or self.input_path is None:
            return

        output_path = filedialog.asksaveasfilename(
            title="Save masked CSV",
            initialdir=str(self.input_path.parent),
            initialfile=f"{self.input_path.stem}_masked.csv",
            defaultextension=".csv",
            filetypes=[("CSV files", "*.csv")],
        )
        if not output_path:
            return

        try:
            self.masked_df.to_csv(output_path, index=False, encoding="utf-8-sig")
        except Exception as exc:
            messagebox.showerror("Save error", str(exc))
            return

        self.status_var.set(f"File saved: {Path(output_path).name}")
        messagebox.showinfo("Saved", "The masked CSV was saved successfully.")

    def _save_audit_report(self) -> None:
        if self.audit_report is None or self.input_path is None or self.masked_df is None:
            return

        output_path = filedialog.asksaveasfilename(
            title="Save audit report",
            initialdir=str(self.input_path.parent),
            initialfile=f"{self.input_path.stem}_audit.csv",
            defaultextension=".csv",
            filetypes=[("CSV files", "*.csv")],
        )
        if not output_path:
            return

        rows = []
        for column, info in self.audit_report.items():
            counts = info.get("counts", {})
            common_fields = {
                "source_file": self.input_path.name,
                "rows_processed": len(self.masked_df),
                "column": str(column),
                "hidden_leak": bool(info.get("hidden_leak", False)),
            }

            if counts:
                for category, count in counts.items():
                    rows.append({
                        **common_fields,
                        "category": category,
                        "count": count,
                    })
            else:
                rows.append({
                    **common_fields,
                    "category": "",
                    "count": 0,
                })

        audit_df = pd.DataFrame(
            rows,
            columns=[
                "source_file",
                "rows_processed",
                "column",
                "category",
                "count",
                "hidden_leak",
            ],
        )

        try:
            audit_df.to_csv(output_path, index=False, encoding="utf-8-sig", sep=",")
        except Exception as exc:
            messagebox.showerror("Save error", str(exc))
            return

        self.status_var.set(f"Audit report saved: {Path(output_path).name}")
        messagebox.showinfo("Saved", "The audit report CSV was saved successfully.")

    def _set_report(self, text: str) -> None:
        self.report.configure(state="normal")
        self.report.delete("1.0", "end")
        self.report.insert("1.0", text)
        self.report.configure(state="disabled")

    def run(self) -> None:
        self.root.mainloop()


if __name__ == "__main__":
    PrivacyLeakApp().run()
