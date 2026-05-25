"""Potentially suspicious traffic detection rules."""

from __future__ import annotations

import pandas as pd


RISK_LEVELS = ["Normal", "Low", "Medium", "High"]
RISK_PRIORITY = {level: index for index, level in enumerate(RISK_LEVELS)}
KNOWN_DESTINATION_PORTS = {
    80,
    8080,
    443,
    53,
    22,
    21,
    25,
    465,
    587,
    110,
    995,
    143,
    993,
    23,
    3389,
    445,
}

HIGH_DATA_TRANSFER_BYTES = 100 * 1024 * 1024
VERY_HIGH_DATA_TRANSFER_BYTES = 1024 * 1024 * 1024


def analyze_risks(df: pd.DataFrame) -> pd.DataFrame:
    """Add Risk Level and Suspicious Reason columns to traffic data."""
    analyzed_df = df.copy()
    if analyzed_df.empty:
        analyzed_df["Risk Level"] = []
        analyzed_df["Suspicious Reason"] = []
        return analyzed_df

    required_columns = {"Source IP", "Destination IP", "Destination Port", "Bytes"}
    if not required_columns.issubset(analyzed_df.columns):
        analyzed_df["Risk Level"] = "Normal"
        analyzed_df["Suspicious Reason"] = ""
        return analyzed_df

    destination_ports = pd.to_numeric(
        analyzed_df["Destination Port"], errors="coerce"
    ).fillna(0).astype(int)
    byte_counts = pd.to_numeric(analyzed_df["Bytes"], errors="coerce").fillna(0)

    source_connection_counts = analyzed_df.groupby("Source IP")["Source IP"].transform(
        "count"
    )
    source_destination_counts = analyzed_df.groupby("Source IP")[
        "Destination IP"
    ].transform("nunique")
    dns_connection_counts = (
        analyzed_df.assign(_is_dns=destination_ports.eq(53).astype(int))
        .groupby("Source IP")["_is_dns"]
        .transform("sum")
    )

    risk_levels: list[str] = []
    suspicious_reasons: list[str] = []

    for index, destination_port in enumerate(destination_ports):
        row_level = "Normal"
        row_reasons: list[str] = []

        if destination_port not in KNOWN_DESTINATION_PORTS:
            row_level = _max_risk(row_level, "Low")
            row_reasons.append("Unknown destination port")

        if byte_counts.iloc[index] > VERY_HIGH_DATA_TRANSFER_BYTES:
            row_level = _max_risk(row_level, "High")
            row_reasons.append("Very high data transfer")
        elif byte_counts.iloc[index] > HIGH_DATA_TRANSFER_BYTES:
            row_level = _max_risk(row_level, "Medium")
            row_reasons.append("High data transfer")

        if destination_port in {22, 23, 3389}:
            row_level = _max_risk(row_level, "Medium")
            row_reasons.append("Remote access protocol detected")

        if destination_port in {21, 23}:
            row_level = _max_risk(row_level, "Medium")
            row_reasons.append("Insecure protocol detected")

        if source_connection_counts.iloc[index] > 100:
            row_level = _max_risk(row_level, "Medium")
            row_reasons.append("Many connections from one source IP")

        if source_destination_counts.iloc[index] > 50:
            row_level = _max_risk(row_level, "Medium")
            row_reasons.append("Many destination hosts from one source IP")

        if dns_connection_counts.iloc[index] > 200:
            row_level = _max_risk(row_level, "Medium")
            row_reasons.append("Excessive DNS queries")

        risk_levels.append(row_level)
        suspicious_reasons.append(", ".join(dict.fromkeys(row_reasons)))

    analyzed_df["Risk Level"] = risk_levels
    analyzed_df["Suspicious Reason"] = suspicious_reasons
    return analyzed_df


def _max_risk(current_level: str, candidate_level: str) -> str:
    if RISK_PRIORITY[candidate_level] > RISK_PRIORITY[current_level]:
        return candidate_level
    return current_level
