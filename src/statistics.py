"""Basic traffic statistics."""

from __future__ import annotations

from dataclasses import dataclass

import pandas as pd


@dataclass(frozen=True)
class TrafficStatistics:
    total_records: int
    total_bytes: int
    unique_source_ips: int
    unique_destination_ips: int
    most_common_category: str
    suspicious_records: int
    high_risk_records: int


def calculate_statistics(df: pd.DataFrame) -> TrafficStatistics:
    """Calculate summary values for the current DataFrame."""
    if df.empty:
        return TrafficStatistics(0, 0, 0, 0, "Нет данных", 0, 0)

    category_counts = df["Category"].value_counts()
    most_common_category = (
        str(category_counts.index[0]) if not category_counts.empty else "Нет данных"
    )

    suspicious_records = 0
    high_risk_records = 0
    if "Risk Level" in df.columns:
        suspicious_records = int((df["Risk Level"] != "Normal").sum())
        high_risk_records = int((df["Risk Level"] == "High").sum())

    return TrafficStatistics(
        total_records=len(df),
        total_bytes=int(df["Bytes"].sum()),
        unique_source_ips=df["Source IP"].nunique(),
        unique_destination_ips=df["Destination IP"].nunique(),
        most_common_category=most_common_category,
        suspicious_records=suspicious_records,
        high_risk_records=high_risk_records,
    )


def format_bytes(byte_count: int) -> str:
    """Format bytes as a short human-readable value."""
    value = float(byte_count)
    units = ["B", "KB", "MB", "GB", "TB"]

    for unit in units:
        if value < 1024 or unit == units[-1]:
            return f"{value:.1f} {unit}" if unit != "B" else f"{int(value)} {unit}"
        value /= 1024

    return f"{byte_count} B"
