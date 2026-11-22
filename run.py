"""
PromptShield Launcher
Starts the FastAPI backend (port 8000) and Streamlit frontend (port 8501) together.
Usage: python run.py
"""

import subprocess
import sys
import os
import time
import signal
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent
VENV_SCRIPTS = PROJECT_ROOT / ".venv" / "Scripts"

# Determine executables from the virtual environment
if sys.platform == "win32":
    PYTHON_EXE = str(VENV_SCRIPTS / "python.exe")
    UVICORN_EXE = str(VENV_SCRIPTS / "uvicorn.exe")
    STREAMLIT_EXE = str(VENV_SCRIPTS / "streamlit.exe")
else:
    PYTHON_EXE = str(VENV_SCRIPTS / "python")
    UVICORN_EXE = str(VENV_SCRIPTS / "uvicorn")
    STREAMLIT_EXE = str(VENV_SCRIPTS / "streamlit")


def _resolve(venv_path: str, fallback: str) -> str:
    return venv_path if Path(venv_path).exists() else fallback


PYTHON = _resolve(PYTHON_EXE, sys.executable)
UVICORN = _resolve(UVICORN_EXE, "uvicorn")
STREAMLIT = _resolve(STREAMLIT_EXE, "streamlit")

processes: list[subprocess.Popen] = []


def shutdown(signum=None, frame=None):
    print("\n[PromptShield] Shutting down all services...")
    for proc in processes:
        try:
            proc.terminate()
        except Exception:
            pass
    for proc in processes:
        try:
            proc.wait(timeout=5)
        except Exception:
            pass
    print("[PromptShield] All services stopped.")
    sys.exit(0)


def main():
    os.chdir(PROJECT_ROOT)

    signal.signal(signal.SIGINT, shutdown)
    signal.signal(signal.SIGTERM, shutdown)

    print("=" * 60)
    print("  PromptShield — Real-Time AI Data Protection")
    print("=" * 60)

    # ── 1. Start FastAPI backend (port 8000) ───────────────────────
    print("[1/2] Starting FastAPI backend on http://127.0.0.1:8000 ...")
    backend_cmd = [
        UVICORN,
        "backend.main:app",
        "--host", "127.0.0.1",
        "--port", "8000",
        "--reload",
    ]
    backend_proc = subprocess.Popen(
        backend_cmd,
        cwd=str(PROJECT_ROOT),
        env={**os.environ, "PYTHONPATH": str(PROJECT_ROOT)},
    )
    processes.append(backend_proc)
    time.sleep(2)  # Give backend a moment to bind

    # ── 2. Start Streamlit frontend (port 8501) ────────────────────
    print("[2/2] Starting Streamlit frontend on http://localhost:8501 ...")
    frontend_cmd = [
        STREAMLIT, "run",
        str(PROJECT_ROOT / "frontend" / "app.py"),
        "--server.port", "8501",
        "--server.headless", "true",
        "--browser.gatherUsageStats", "false",
    ]
    frontend_proc = subprocess.Popen(
        frontend_cmd,
        cwd=str(PROJECT_ROOT),
        env={**os.environ, "PYTHONPATH": str(PROJECT_ROOT)},
    )
    processes.append(frontend_proc)

    print()
    print("  Backend  → http://127.0.0.1:8000")
    print("  API Docs → http://127.0.0.1:8000/docs")
    print("  Frontend → http://localhost:8501")
    print()
    print("  Press Ctrl+C to stop all services.")
    print("=" * 60)

    try:
        while True:
            for proc in processes:
                if proc.poll() is not None:
                    print(f"[PromptShield] Service PID {proc.pid} exited. Stopping all.")
                    shutdown()
            time.sleep(1)
    except KeyboardInterrupt:
        shutdown()


if __name__ == "__main__":
    main()
