"""Traffic classification by protocol ports."""

from __future__ import annotations

import pandas as pd


CATEGORY_ORDER = [
    "HTTP",
    "HTTPS",
    "DNS",
    "SSH",
    "FTP",
    "Email",
    "Other / Unknown",
]


def classify_by_ports(source_port: int | str, destination_port: int | str) -> str:
    """Return a traffic category using source and destination ports."""
    ports = {_to_int(source_port), _to_int(destination_port)}

    if 80 in ports or 8080 in ports:
        return "HTTP"
    if 443 in ports:
        return "HTTPS"
    if 53 in ports:
        return "DNS"
    if 22 in ports:
        return "SSH"
    if 21 in ports:
        return "FTP"
    if ports.intersection({25, 465, 587, 110, 995, 143, 993}):
        return "Email"

    return "Other / Unknown"


def add_category_column(df: pd.DataFrame) -> pd.DataFrame:
    """Add or replace the Category column in a copy of the input DataFrame."""
    classified_df = df.copy()
    classified_df["Category"] = classified_df.apply(
        lambda row: classify_by_ports(row["Source Port"], row["Destination Port"]),
        axis=1,
    )
    return classified_df


def _to_int(value: int | str) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None
