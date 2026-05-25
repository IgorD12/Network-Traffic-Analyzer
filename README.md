# Network Traffic Analyzer

**Work in progress.**

Network Traffic Analyzer is a Windows desktop prototype for analyzing, classifying, and visualizing network traffic. The project is being developed as a bachelor's thesis prototype and is not intended to be a professional IDS/IPS system or a full Wireshark replacement.

The application is inspired by the logic of Windows Task Manager: it displays network flows in a table, calculates basic statistics, visualizes traffic distribution, and highlights potentially suspicious connections.

## Current Features

- Windows desktop GUI built with PySide6.
- Live traffic processing mode using Scapy and psutil.
- CSV import mode for testing and demonstrations.
- Table view with network flows and connection metadata.
- Traffic classification by protocol ports.
- Pie chart visualization by traffic category.
- Pie chart visualization by application.
- Application statistics view with traffic usage bars.
- Grouping of small application slices into `Other`.
- Drill-down view for the `Other` group.
- Risk analysis with `Risk Level` and `Suspicious Reason`.
- Row highlighting for potentially suspicious connections.
- Basic traffic statistics:
  - total records,
  - total traffic volume,
  - unique source IP addresses,
  - unique destination IP addresses,
  - most common traffic category,
  - suspicious records,
  - high risk records.

## Risk Levels

The application does not claim that a connection is an attack. Risk levels only indicate that a connection may be potentially suspicious or may require attention.

Implemented rules include:

- unknown destination port,
- high data transfer,
- very high data transfer,
- remote access protocols,
- insecure protocols,
- many connections from one source IP,
- many destination hosts from one source IP,
- excessive DNS queries.

## Technologies

- Python 3.12
- PySide6
- pandas
- matplotlib
- psutil
- Scapy
- CSV input support

## Important Note

Live packet capture on Windows usually requires Npcap. If Npcap is not installed or packet capture permissions are not available, the application will show a clear live-capture status message instead of crashing.

## Run

```powershell
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python main.py
```

---

# Network Traffic Analyzer

**Práce je stále ve vývoji.**

Network Traffic Analyzer je desktopový prototyp pro Windows určený k analýze, klasifikaci a vizualizaci síťového provozu. Projekt vzniká jako prototyp pro bakalářskou práci a není určen jako profesionální IDS/IPS systém ani jako plnohodnotná náhrada Wiresharku.

Aplikace je inspirována logikou Správce úloh ve Windows: zobrazuje síťové toky v tabulce, počítá základní statistiky, vizualizuje rozdělení provozu a zvýrazňuje potenciálně podezřelá spojení.

## Aktuální funkce

- Desktopové GUI pro Windows postavené na PySide6.
- Režim živého zpracování síťového provozu pomocí Scapy a psutil.
- Import CSV souborů pro testování a demonstraci.
- Tabulka síťových toků a metadat spojení.
- Klasifikace provozu podle portů.
- Koláčový graf podle typu provozu.
- Koláčový graf podle aplikací.
- Statistický pohled na aplikace s barevnými pruhy využití provozu.
- Seskupování malých aplikací do položky `Other`.
- Detailní pohled na skupinu `Other`.
- Analýza rizika pomocí `Risk Level` a `Suspicious Reason`.
- Zvýraznění potenciálně podezřelých řádků v tabulce.
- Základní statistiky provozu:
  - celkový počet záznamů,
  - celkový objem provozu,
  - unikátní zdrojové IP adresy,
  - unikátní cílové IP adresy,
  - nejčastější kategorie provozu,
  - podezřelé záznamy,
  - záznamy s vysokým rizikem.

## Úrovně rizika

Aplikace netvrdí, že dané spojení je útok. Úroveň rizika pouze označuje spojení, které může být potenciálně podezřelé nebo může vyžadovat pozornost.

Implementovaná pravidla zahrnují:

- neznámý cílový port,
- vysoký objem přenesených dat,
- velmi vysoký objem přenesených dat,
- protokoly pro vzdálený přístup,
- nezabezpečené protokoly,
- mnoho spojení z jedné zdrojové IP adresy,
- mnoho cílových hostitelů z jedné zdrojové IP adresy,
- nadměrné množství DNS dotazů.

## Technologie

- Python 3.12
- PySide6
- pandas
- matplotlib
- psutil
- Scapy
- podpora CSV vstupu

## Důležitá poznámka

Živý záchyt paketů ve Windows obvykle vyžaduje Npcap. Pokud Npcap není nainstalován nebo nejsou dostupná oprávnění pro záchyt paketů, aplikace zobrazí srozumitelný stav live režimu místo pádu.

## Spuštění

```powershell
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python main.py
```
