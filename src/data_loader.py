"""CSV loading and validation."""

from __future__ import annotations

from pathlib import Path

import pandas as pd


REQUIRED_COLUMNS = [
    "Time",
    "Source IP",
    "Destination IP",
    "Protocol",
    "Source Port",
    "Destination Port",
    "Packets",
    "Bytes",
]


class CsvValidationError(ValueError):
    """Raised when the CSV file cannot be used by the application."""


def load_traffic_csv(file_path: str | Path) -> pd.DataFrame:
    """Load a CSV file and validate required traffic columns."""
    try:
        df = pd.read_csv(file_path)
    except Exception as exc:
        raise CsvValidationError(f"Не удалось прочитать CSV-файл: {exc}") from exc

    missing_columns = [column for column in REQUIRED_COLUMNS if column not in df.columns]
    if missing_columns:
        raise CsvValidationError(
            "В CSV-файле отсутствуют обязательные колонки: "
            + ", ".join(missing_columns)
        )

    df = df[REQUIRED_COLUMNS].copy()
    _convert_numeric_columns(df)
    return df


def _convert_numeric_columns(df: pd.DataFrame) -> None:
    for column in ["Source Port", "Destination Port", "Packets", "Bytes"]:
        df[column] = pd.to_numeric(df[column], errors="coerce").fillna(0).astype(int)
