"""Qt table model for displaying pandas DataFrames."""

from __future__ import annotations

import pandas as pd
from PySide6.QtCore import QAbstractTableModel, QModelIndex, Qt
from PySide6.QtGui import QColor, QBrush


class PandasTableModel(QAbstractTableModel):
    """Read-only model that connects a pandas DataFrame to QTableView."""

    def __init__(self, dataframe: pd.DataFrame | None = None) -> None:
        super().__init__()
        self._dataframe = dataframe if dataframe is not None else pd.DataFrame()

    def rowCount(self, parent: QModelIndex = QModelIndex()) -> int:
        return 0 if parent.isValid() else len(self._dataframe)

    def columnCount(self, parent: QModelIndex = QModelIndex()) -> int:
        return 0 if parent.isValid() else len(self._dataframe.columns)

    def data(self, index: QModelIndex, role: int = Qt.DisplayRole) -> str | QBrush | None:
        if not index.isValid():
            return None

        if role == Qt.BackgroundRole:
            return self._row_background(index.row())

        if role != Qt.DisplayRole:
            return None

        value = self._dataframe.iat[index.row(), index.column()]
        return str(value)

    def headerData(
        self,
        section: int,
        orientation: Qt.Orientation,
        role: int = Qt.DisplayRole,
    ) -> str | int | None:
        if role != Qt.DisplayRole:
            return None

        if orientation == Qt.Horizontal:
            return str(self._dataframe.columns[section])

        return section + 1

    def set_dataframe(self, dataframe: pd.DataFrame) -> None:
        self.beginResetModel()
        self._dataframe = dataframe.copy()
        self.endResetModel()

    def _row_background(self, row: int) -> QBrush | None:
        if "Risk Level" not in self._dataframe.columns:
            return None

        risk_level = str(self._dataframe.iloc[row]["Risk Level"])
        if risk_level == "Medium":
            return QBrush(QColor(255, 220, 220))
        if risk_level == "High":
            return QBrush(QColor(255, 170, 170))

        return None
