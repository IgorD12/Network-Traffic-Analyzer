"""Main PySide6 window for the network traffic analyzer."""

from __future__ import annotations

import math
from pathlib import Path

import pandas as pd
from matplotlib.backends.backend_qtagg import FigureCanvasQTAgg as FigureCanvas
from matplotlib.figure import Figure
from PySide6.QtCore import QTimer, Qt
from PySide6.QtGui import QColor, QPalette
from PySide6.QtWidgets import (
    QComboBox,
    QFileDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QSplitter,
    QTableView,
    QVBoxLayout,
    QWidget,
)

from src.classifier import CATEGORY_ORDER, add_category_column
from src.data_loader import CsvValidationError, load_traffic_csv
from src.live_capture import LIVE_COLUMNS, LiveTrafficCollector
from src.risk_analyzer import analyze_risks
from src.statistics import calculate_statistics, format_bytes
from src.table_model import PandasTableModel


CSV_COLUMNS = [
    "Time",
    "Source IP",
    "Destination IP",
    "Protocol",
    "Source Port",
    "Destination Port",
    "Category",
    "Packets",
    "Bytes",
]

ALL_CATEGORIES = "Все категории"
CHART_BY_CATEGORY = "По типам"
CHART_BY_APPLICATION = "По приложениям"
VIEW_MODE_CHART = "Диаграмма"
VIEW_MODE_STATISTICS = "Статистика"


class MainWindow(QMainWindow):
    """Task Manager inspired main window for live network traffic analysis."""

    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle("Network Traffic Analyzer")
        self.resize(1320, 800)

        self.live_collector = LiveTrafficCollector()
        self.refresh_timer = QTimer(self)
        self.refresh_timer.setInterval(1000)

        self.full_dataframe = pd.DataFrame(columns=LIVE_COLUMNS)
        self.filtered_dataframe = self.full_dataframe.copy()
        self.table_model = PandasTableModel(self.filtered_dataframe)
        self.show_other_detail = False
        self.other_detail_data = pd.Series(dtype="int64")
        self.clickable_wedges = {}

        self.title_label = QLabel("Network Traffic Analyzer")
        self.open_button = QPushButton("Открыть CSV")
        self.category_filter = QComboBox()
        self.view_mode_filter = QComboBox()
        self.chart_mode_filter = QComboBox()
        self.detail_status_label = QLabel("Окно в режиме детального просмотра")
        self.back_to_main_chart_button = QPushButton("Вернуться к крупному формату")
        self.live_status_label = QLabel()
        self.table_view = QTableView()
        self.figure = Figure(figsize=(5, 4), tight_layout=True)
        self.chart_canvas = FigureCanvas(self.figure)
        self.app_statistics_widget = QWidget()
        self.app_statistics_layout = QVBoxLayout(self.app_statistics_widget)
        self.app_statistics_scroll = QScrollArea()

        self.total_records_label = QLabel()
        self.total_bytes_label = QLabel()
        self.unique_source_ips_label = QLabel()
        self.unique_destination_ips_label = QLabel()
        self.most_common_category_label = QLabel()
        self.suspicious_records_label = QLabel()
        self.high_risk_records_label = QLabel()

        self._build_ui()
        self._connect_signals()
        self.start_live_capture()

    def _build_ui(self) -> None:
        central_widget = QWidget()
        root_layout = QVBoxLayout(central_widget)
        root_layout.setContentsMargins(14, 12, 14, 14)
        root_layout.setSpacing(12)

        root_layout.addLayout(self._build_top_bar())
        root_layout.addWidget(self._build_status_panel())
        root_layout.addWidget(self._build_statistics_panel())
        root_layout.addWidget(self._build_content_splitter(), stretch=1)

        self.setCentralWidget(central_widget)
        self._apply_styles()

    def _build_top_bar(self) -> QHBoxLayout:
        self.title_label.setObjectName("titleLabel")
        self.open_button.setCursor(Qt.PointingHandCursor)

        self.category_filter.addItem(ALL_CATEGORIES)
        self.category_filter.addItems(CATEGORY_ORDER)
        self.category_filter.setMinimumWidth(210)

        top_bar = QHBoxLayout()
        top_bar.addWidget(self.title_label)
        top_bar.addStretch()
        top_bar.addWidget(self.open_button)
        top_bar.addWidget(QLabel("Фильтр:"))
        top_bar.addWidget(self.category_filter)
        return top_bar

    def _build_status_panel(self) -> QFrame:
        panel = QFrame()
        panel.setObjectName("statusPanel")

        layout = QHBoxLayout(panel)
        layout.setContentsMargins(14, 10, 14, 10)
        self.live_status_label.setObjectName("liveStatus")
        self.live_status_label.setText("Запуск live-захвата...")

        layout.addWidget(QLabel("Live-режим:"))
        layout.addWidget(self.live_status_label)
        layout.addStretch()
        return panel

    def _build_statistics_panel(self) -> QFrame:
        panel = QFrame()
        panel.setObjectName("statisticsPanel")

        layout = QGridLayout(panel)
        layout.setContentsMargins(14, 12, 14, 12)
        layout.setHorizontalSpacing(28)
        layout.setVerticalSpacing(8)

        items = [
            ("Сетевых потоков", self.total_records_label),
            ("Общий объём", self.total_bytes_label),
            ("Уникальные Source IP", self.unique_source_ips_label),
            ("Уникальные Destination IP", self.unique_destination_ips_label),
            ("Самый частый тип", self.most_common_category_label),
            ("Suspicious records", self.suspicious_records_label),
            ("High risk records", self.high_risk_records_label),
        ]

        for index, (caption, value_label) in enumerate(items):
            caption_label = QLabel(caption)
            caption_label.setObjectName("statCaption")
            value_label.setObjectName("statValue")
            layout.addWidget(caption_label, 0, index)
            layout.addWidget(value_label, 1, index)

        return panel

    def _build_content_splitter(self) -> QSplitter:
        self.table_view.setModel(self.table_model)
        self.table_view.setAlternatingRowColors(True)
        self.table_view.setSortingEnabled(True)
        self.table_view.setSelectionBehavior(QTableView.SelectRows)
        self.table_view.setEditTriggers(QTableView.NoEditTriggers)
        self.table_view.horizontalHeader().setStretchLastSection(True)
        self._apply_table_palette()

        self.chart_mode_filter.addItem(CHART_BY_CATEGORY)
        self.chart_mode_filter.addItem(CHART_BY_APPLICATION)
        self.chart_mode_filter.setMinimumWidth(180)
        self.view_mode_filter.addItem(VIEW_MODE_CHART)
        self.view_mode_filter.addItem(VIEW_MODE_STATISTICS)
        self.view_mode_filter.setMinimumWidth(150)
        self.detail_status_label.setObjectName("detailStatus")
        self.detail_status_label.setVisible(False)
        self.back_to_main_chart_button.setCursor(Qt.PointingHandCursor)
        self.back_to_main_chart_button.setVisible(False)
        self.app_statistics_layout.setContentsMargins(0, 6, 0, 0)
        self.app_statistics_layout.setSpacing(10)
        self.app_statistics_layout.addStretch()
        self.app_statistics_scroll.setWidget(self.app_statistics_widget)
        self.app_statistics_scroll.setWidgetResizable(True)
        self.app_statistics_scroll.setVisible(False)
        self.app_statistics_scroll.setObjectName("appStatisticsScroll")

        chart_panel = QFrame()
        chart_panel.setObjectName("chartPanel")
        chart_layout = QVBoxLayout(chart_panel)
        chart_layout.setContentsMargins(12, 12, 12, 12)

        chart_header = QHBoxLayout()
        chart_title = QLabel("Распределение трафика")
        chart_title.setObjectName("chartTitle")
        chart_header.addWidget(chart_title)
        chart_header.addStretch()
        chart_header.addWidget(self.chart_mode_filter)

        view_mode_row = QHBoxLayout()
        view_mode_row.addWidget(QLabel("Режим просмотра:"))
        view_mode_row.addWidget(self.view_mode_filter)
        view_mode_row.addStretch()

        chart_layout.addLayout(chart_header)
        chart_layout.addLayout(view_mode_row)
        chart_layout.addWidget(self.detail_status_label)
        chart_layout.addWidget(self.chart_canvas, stretch=1)
        chart_layout.addWidget(self.app_statistics_scroll, stretch=1)
        chart_layout.addWidget(self.back_to_main_chart_button, alignment=Qt.AlignCenter)

        splitter = QSplitter(Qt.Horizontal)
        splitter.addWidget(self.table_view)
        splitter.addWidget(chart_panel)
        splitter.setSizes([880, 390])
        return splitter

    def _apply_table_palette(self) -> None:
        palette = self.table_view.palette()
        palette.setColor(QPalette.Base, QColor("#FFFFFF"))
        palette.setColor(QPalette.AlternateBase, QColor("#F8FAFC"))
        palette.setColor(QPalette.Text, QColor("#111111"))
        palette.setColor(QPalette.Highlight, QColor("#CCE8FF"))
        palette.setColor(QPalette.HighlightedText, QColor("#000000"))
        self.table_view.setPalette(palette)
        self.table_view.viewport().setPalette(palette)

    def _connect_signals(self) -> None:
        self.open_button.clicked.connect(self.open_csv_file)
        self.category_filter.currentTextChanged.connect(self.apply_filter)
        self.view_mode_filter.currentTextChanged.connect(self.change_view_mode)
        self.chart_mode_filter.currentTextChanged.connect(self.change_chart_mode)
        self.back_to_main_chart_button.clicked.connect(self.return_to_main_chart)
        self.refresh_timer.timeout.connect(self.refresh_live_data)
        self.chart_canvas.mpl_connect("button_press_event", self.handle_chart_click)

    def change_chart_mode(self) -> None:
        self.show_other_detail = False
        self.update_chart()

    def change_view_mode(self) -> None:
        self.show_other_detail = False
        self.update_view()

    def return_to_main_chart(self) -> None:
        self.show_other_detail = False
        self.update_chart()

    def start_live_capture(self) -> None:
        self.live_collector.start()
        self.refresh_timer.start()

    def refresh_live_data(self) -> None:
        snapshot = self.live_collector.snapshot()
        if not snapshot.empty:
            self.full_dataframe = analyze_risks(snapshot)

        status = self.live_collector.status
        if self.live_collector.error_message:
            status = self.live_collector.error_message
        elif self.full_dataframe.empty:
            status = f"{status}. Ожидание сетевого трафика..."
        else:
            status = f"{status}. Потоков: {len(self.full_dataframe)}"

        self.live_status_label.setText(status)
        self.apply_filter()

    def open_csv_file(self) -> None:
        file_path, _ = QFileDialog.getOpenFileName(
            self,
            "Открыть CSV-файл",
            str(Path.cwd()),
            "CSV files (*.csv);;All files (*.*)",
        )
        if file_path:
            self.load_csv(Path(file_path))

    def load_csv(self, file_path: Path) -> None:
        try:
            loaded_df = load_traffic_csv(file_path)
            csv_df = add_category_column(loaded_df)[CSV_COLUMNS]
            csv_df.insert(1, "Application", "CSV import")
            csv_df.insert(2, "PID", "")
            self.full_dataframe = analyze_risks(csv_df[LIVE_COLUMNS])
        except CsvValidationError as exc:
            QMessageBox.critical(self, "Ошибка CSV", str(exc))
            return

        self.category_filter.blockSignals(True)
        self.category_filter.setCurrentText(ALL_CATEGORIES)
        self.category_filter.blockSignals(False)
        self.live_status_label.setText("Показан CSV-файл. Live-режим продолжает работать в фоне.")
        self.apply_filter()

    def apply_filter(self) -> None:
        selected_category = self.category_filter.currentText()
        if selected_category == ALL_CATEGORIES:
            self.filtered_dataframe = self.full_dataframe.copy()
        else:
            self.filtered_dataframe = self.full_dataframe[
                self.full_dataframe["Category"] == selected_category
            ].copy()

        self.update_view()

    def update_view(self) -> None:
        self.table_model.set_dataframe(self.filtered_dataframe)
        self.table_view.resizeColumnsToContents()
        self.update_statistics()
        if self.view_mode_filter.currentText() == VIEW_MODE_STATISTICS:
            self.update_app_statistics_view()
        else:
            self.update_chart()

    def update_statistics(self) -> None:
        stats = calculate_statistics(self.filtered_dataframe)
        self.total_records_label.setText(str(stats.total_records))
        self.total_bytes_label.setText(format_bytes(stats.total_bytes))
        self.unique_source_ips_label.setText(str(stats.unique_source_ips))
        self.unique_destination_ips_label.setText(str(stats.unique_destination_ips))
        self.most_common_category_label.setText(stats.most_common_category)
        self.suspicious_records_label.setText(str(stats.suspicious_records))
        self.high_risk_records_label.setText(str(stats.high_risk_records))

    def update_chart(self) -> None:
        self.figure.clear()
        axis = self.figure.add_subplot(111)
        self.clickable_wedges = {}
        self.chart_canvas.setVisible(True)
        self.app_statistics_scroll.setVisible(False)
        self.chart_mode_filter.setEnabled(True)
        self.detail_status_label.setVisible(self.show_other_detail)
        self.back_to_main_chart_button.setVisible(self.show_other_detail)

        if self.filtered_dataframe.empty:
            axis.text(0.5, 0.5, "Нет данных", ha="center", va="center")
            axis.set_axis_off()
            self.chart_canvas.draw()
            return

        is_application_chart = self.chart_mode_filter.currentText() == CHART_BY_APPLICATION
        if is_application_chart:
            application_data = (
                self.filtered_dataframe.groupby("Application")["Bytes"]
                .sum()
                .sort_values(ascending=False)
            )
            chart_data = self.prepare_application_chart_data(application_data)
        else:
            self.show_other_detail = False
            chart_data = (
                self.filtered_dataframe.groupby("Category")["Bytes"]
                .sum()
                .reindex(CATEGORY_ORDER, fill_value=0)
            )
            chart_data = chart_data[chart_data > 0]

        if chart_data.empty:
            axis.text(0.5, 0.5, "Нет данных для диаграммы", ha="center", va="center")
            axis.set_axis_off()
            self.chart_canvas.draw()
            return

        colors = [
            "#0078D4",
            "#2E7D32",
            "#F9A825",
            "#6A1B9A",
            "#C62828",
            "#00838F",
            "#757575",
            "#AD1457",
        ]
        total_bytes = int(chart_data.sum())
        percentages = chart_data / total_bytes * 100
        labels = [
            str(label) if percentage >= 5 else ""
            for label, percentage in zip(chart_data.index, percentages)
        ]
        pie_colors = colors[: len(chart_data)]
        wedges, _, _ = axis.pie(
            chart_data.values,
            labels=labels,
            autopct=lambda pct: f"{pct:.1f}%" if pct >= 5 else "",
            pctdistance=0.62,
            labeldistance=1.08,
            startangle=90,
            colors=pie_colors,
            radius=0.82,
            wedgeprops={"linewidth": 1.2, "edgecolor": "white"},
            textprops={"color": "#111111", "fontsize": 10},
        )

        for wedge, label in zip(wedges, chart_data.index):
            if label == "Other" and is_application_chart and not self.show_other_detail:
                wedge.set_picker(True)
                self.clickable_wedges[wedge] = "Other"

        legend_columns = 2 if len(chart_data) <= 4 else 3
        axis.legend(
            wedges,
            chart_data.index,
            loc="upper center",
            bbox_to_anchor=(0.5, 1.22),
            ncol=legend_columns,
            frameon=False,
            fontsize=9,
            handlelength=1.1,
            columnspacing=1.0,
        )

        small_slices = [
            (index, wedge, str(label), float(percent))
            for index, (wedge, label, percent) in enumerate(
                zip(wedges, chart_data.index, percentages)
            )
            if percent < 5
        ]
        for small_index, (_, wedge, label, percent) in enumerate(small_slices):
            angle = math.radians((wedge.theta1 + wedge.theta2) / 2)
            arrow_x = math.cos(angle) * 0.82
            arrow_y = math.sin(angle) * 0.82
            label_x = math.cos(angle) * 1.08
            label_y = 1.02 + small_index * 0.13
            horizontal_alignment = "left" if label_x >= 0 else "right"

            axis.annotate(
                f"{label} ({percent:.1f}%)",
                xy=(arrow_x, arrow_y),
                xytext=(label_x, label_y),
                ha=horizontal_alignment,
                va="center",
                fontsize=9,
                color="#111111",
                arrowprops={
                    "arrowstyle": "-",
                    "color": "#555555",
                    "linewidth": 0.9,
                    "shrinkA": 0,
                    "shrinkB": 0,
                },
            )

        center_text = (
            "Other\n" + format_bytes(int(chart_data.sum()))
            if self.show_other_detail
            else format_bytes(int(self.filtered_dataframe["Bytes"].sum()))
        )
        axis.text(
            0,
            0,
            center_text,
            ha="center",
            va="center",
            fontsize=11,
            fontweight="bold",
            color="#202020",
        )
        axis.axis("equal")
        self.chart_canvas.draw()

    def update_app_statistics_view(self) -> None:
        self.chart_canvas.setVisible(False)
        self.app_statistics_scroll.setVisible(True)
        self.chart_mode_filter.setEnabled(False)
        self.detail_status_label.setVisible(False)
        self.back_to_main_chart_button.setVisible(False)
        self.clickable_wedges = {}

        while self.app_statistics_layout.count() > 0:
            item = self.app_statistics_layout.takeAt(0)
            widget = item.widget()
            if widget is not None:
                widget.deleteLater()

        if self.filtered_dataframe.empty:
            self._add_empty_app_statistics_label()
            return

        app_data = (
            self.filtered_dataframe.groupby("Application")["Bytes"]
            .sum()
            .sort_values(ascending=False)
        )
        total_bytes = int(app_data.sum())
        if total_bytes <= 0:
            self._add_empty_app_statistics_label()
            return

        colors = [
            "#0078D4",
            "#2E7D32",
            "#F9A825",
            "#6A1B9A",
            "#C62828",
            "#00838F",
            "#AD1457",
            "#5D4037",
        ]
        for index, (application, bytes_count) in enumerate(app_data.items()):
            percent = bytes_count / total_bytes * 100
            row = QWidget()
            row_layout = QVBoxLayout(row)
            row_layout.setContentsMargins(0, 0, 0, 0)
            row_layout.setSpacing(4)

            header = QHBoxLayout()
            app_label = QLabel(str(application))
            app_label.setObjectName("appNameLabel")
            percent_label = QLabel(f"{percent:.1f}% · {format_bytes(int(bytes_count))}")
            percent_label.setObjectName("appPercentLabel")
            header.addWidget(app_label)
            header.addStretch()
            header.addWidget(percent_label)

            bar = QProgressBar()
            bar.setRange(0, 1000)
            bar.setValue(int(percent * 10))
            bar.setTextVisible(False)
            bar.setFixedHeight(12)
            bar.setObjectName("trafficUsageBar")
            bar.setStyleSheet(
                f"""
                QProgressBar {{
                    background: #ECEFF3;
                    border: 0;
                    border-radius: 4px;
                }}
                QProgressBar::chunk {{
                    background: {colors[index % len(colors)]};
                    border-radius: 4px;
                }}
                """
            )

            row_layout.addLayout(header)
            row_layout.addWidget(bar)
            self.app_statistics_layout.addWidget(row)

        self.app_statistics_layout.addStretch()

    def _add_empty_app_statistics_label(self) -> None:
        empty_label = QLabel("Нет данных для статистики")
        empty_label.setObjectName("emptyStatisticsLabel")
        self.app_statistics_layout.addWidget(empty_label)
        self.app_statistics_layout.addStretch()

    def prepare_application_chart_data(self, application_data: pd.Series) -> pd.Series:
        if application_data.empty:
            self.other_detail_data = pd.Series(dtype="int64")
            return application_data

        total_bytes = int(application_data.sum())
        if total_bytes <= 0:
            self.other_detail_data = pd.Series(dtype="int64")
            return application_data

        percentages = application_data / total_bytes * 100
        small_items = application_data[percentages < 5]
        large_items = application_data[percentages >= 5]
        self.other_detail_data = small_items

        if self.show_other_detail:
            if small_items.empty:
                self.show_other_detail = False
                return application_data
            return small_items

        if len(small_items) <= 1:
            return application_data

        chart_data = large_items.copy()
        chart_data.loc["Other"] = int(small_items.sum())
        return chart_data.sort_values(ascending=False)

    def handle_chart_click(self, event) -> None:
        if event.inaxes is None:
            return

        if self.show_other_detail:
            self.show_other_detail = False
            self.update_chart()
            return

        for wedge, label in self.clickable_wedges.items():
            contains, _ = wedge.contains(event)
            if contains and label == "Other":
                self.show_other_detail = True
                self.update_chart()
                return

    def closeEvent(self, event) -> None:  # noqa: N802
        self.live_collector.stop()
        super().closeEvent(event)

    def _apply_styles(self) -> None:
        self.setStyleSheet(
            """
            QMainWindow {
                background: #F3F3F3;
            }
            QLabel {
                color: #202020;
                font-size: 12px;
            }
            #titleLabel {
                font-size: 22px;
                font-weight: 600;
            }
            QPushButton {
                background: #FFFFFF;
                border: 1px solid #C8C8C8;
                border-radius: 4px;
                color: #111111;
                padding: 7px 14px;
            }
            QPushButton:hover {
                background: #EAF4FF;
                border-color: #0078D4;
            }
            QComboBox {
                background: #FFFFFF;
                border: 1px solid #C8C8C8;
                border-radius: 4px;
                color: #111111;
                padding: 6px 10px;
            }
            QComboBox QAbstractItemView {
                background: #FFFFFF;
                color: #111111;
                selection-background-color: #CCE8FF;
                selection-color: #000000;
            }
            #statusPanel,
            #statisticsPanel,
            #chartPanel {
                background: #FFFFFF;
                border: 1px solid #DADADA;
                border-radius: 6px;
            }
            #statCaption {
                color: #606060;
            }
            #statValue {
                font-size: 18px;
                font-weight: 600;
            }
            #chartTitle {
                font-size: 16px;
                font-weight: 600;
            }
            #liveStatus {
                color: #454545;
            }
            #detailStatus {
                color: #6A1B9A;
                font-weight: 600;
                padding-top: 4px;
            }
            #appStatisticsScroll {
                background: #FFFFFF;
                border: 0;
            }
            #appStatisticsScroll QWidget {
                background: #FFFFFF;
            }
            #appNameLabel {
                color: #111111;
                font-weight: 600;
            }
            #appPercentLabel {
                color: #454545;
                font-weight: 600;
            }
            #emptyStatisticsLabel {
                color: #606060;
                padding: 12px;
            }
            QTableView {
                background: #FFFFFF;
                alternate-background-color: #F8FAFC;
                color: #111111;
                gridline-color: #E1E1E1;
                border: 1px solid #DADADA;
                selection-background-color: #CCE8FF;
                selection-color: #000000;
            }
            QHeaderView::section {
                background: #F7F7F7;
                color: #111111;
                border: 0;
                border-right: 1px solid #DADADA;
                border-bottom: 1px solid #DADADA;
                padding: 6px;
                font-weight: 600;
            }
            """
        )
