"""One-command launcher: FastAPI backend (8000) + Streamlit dashboard (8501)."""
import os
import subprocess
import sys

host = os.getenv("AEGIS_HOST", "127.0.0.1")
procs = [
    subprocess.Popen([sys.executable, "-m", "uvicorn", "backend.main:app", "--host", host, "--port", "8000"]),
    subprocess.Popen([sys.executable, "-m", "streamlit", "run", "app.py", "--server.address", host,
                      "--server.port", "8501", "--browser.gatherUsageStats", "false"]),
]
try:
    for p in procs:
        p.wait()
except KeyboardInterrupt:
    pass
finally:
    for p in procs:
        p.terminate()
