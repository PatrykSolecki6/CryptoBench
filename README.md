# CryptoBench

Running times of classical and post-quantum algorithms from `pyca/cryptography`
(key establishment, digital signatures, authenticated encryption).

## Setup (Windows, PowerShell)

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## Run the benchmark (about 5 minutes; close other programs first)

```powershell
python my_project.py results/run-1     # usual machine
python my_project.py results/run-2     # second environment (same script, unchanged)
```

Each run writes `raw.csv` (one row per timed run, warm-up included) and
`system_info.txt` (Python, cryptography and OpenSSL versions, CPU, OS).

## Tables and plots

```powershell
python analyse.py results/run-1 "Usual machine"
python analyse.py results/run-2 "Second environment"
```

This reads `raw.csv` (never changes it) and writes `table_*.md`, `table_*.csv`
and `plot_*.png` into the same folder. Statistics leave out run 0; medians and
IQRs (Q3 − Q1 via `statistics.quantiles(n=4)`) are in milliseconds.
