#!/usr/bin/env python3
"""
Benchmark thực nghiệm hiệu năng, độ trễ (mean / p50 / p95 / p99), bộ nhớ RAM (VmRSS)
và khả năng mở rộng (1 -> 500 dịch vụ) của pipeline AI AIOps trên CPU thật.

Cách chạy:
  python3 scripts/benchmark_ai.py                     # Benchmark 1 lần đầy đủ (1 -> 500 dịch vụ)
  python3 scripts/benchmark_ai.py --live              # Bảng giám sát hiệu năng REALTIME mỗi 2 giây (Ctrl+C dừng)
  python3 scripts/benchmark_ai.py --live --interval 2 # Tùy chỉnh chu kỳ cập nhật live
  python3 scripts/benchmark_ai.py --json              # Xuất kết quả JSON
"""

import argparse
from collections import deque
import json
import os
import platform
import sys
import time
import urllib.request
from datetime import datetime
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
VENV_DIR = PROJECT_ROOT / ".venv"
VENV_PYTHON = VENV_DIR / "bin" / "python"
if VENV_PYTHON.exists() and Path(sys.prefix).resolve() != VENV_DIR.resolve():
    os.execv(str(VENV_PYTHON), [str(VENV_PYTHON), str(Path(__file__).resolve()), *sys.argv[1:]])

import joblib
import numpy as np
import pandas as pd
import sklearn
import xgboost

AI_DIR = PROJECT_ROOT / "ai"
sys.path.insert(0, str(AI_DIR))
sys.path.insert(0, str(AI_DIR / "collector"))

import eif_model  # noqa: F401, E402
from eif_model import load_eif_from_bundle  # noqa: E402
from prepare_two_stage_datasets import compute_5m_trend_forecast  # noqa: E402

M1_PATH = AI_DIR / "models" / "model1_eif_detector.pkl"
M2_PATH = AI_DIR / "models" / "model2_rca_classifier.pkl"
DATASET_PATH = AI_DIR / "dataset" / "aiops_network_dataset.csv"


def get_rss_mb(pid: Optional[int] = None) -> float:
    """Đọc RAM vật lý thực tế (VmRSS) của tiến trình hiện tại hoặc PID chỉ định từ /proc."""
    path = f"/proc/{pid}/status" if pid is not None else "/proc/self/status"
    try:
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1]) / 1024.0
    except OSError:
        pass
    return 0.0


def find_backend_pid() -> Optional[int]:
    """Tìm PID của tiến trình AIOps backend (app.py) đang chạy trên máy."""
    try:
        for entry in os.listdir("/proc"):
            if not entry.isdigit():
                continue
            pid = int(entry)
            try:
                cmd = Path(f"/proc/{pid}/cmdline").read_bytes().decode("utf-8", "ignore")
            except OSError:
                continue
            if "monitoring/aiops-dashboard/backend/app.py" in cmd and "python" in cmd:
                return pid
    except OSError:
        pass
    return None


def read_proc_cpu_ticks(pid: int) -> Optional[int]:
    """Đọc tổng utime + stime (jiffies) của 1 PID từ /proc/<pid>/stat."""
    try:
        raw = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
        rparen = raw.rfind(")")
        if rparen < 0:
            return None
        fields = raw[rparen + 2 :].split()
        # Sau trường comm (field 2): field 14 = utime (index 11), field 15 = stime (index 12)
        return int(fields[11]) + int(fields[12])
    except (OSError, IndexError, ValueError):
        return None


def read_host_cpu_ticks() -> Optional[Tuple[int, int]]:
    """Đọc (idle, total) ticks của toàn máy chủ từ /proc/stat."""
    try:
        with open("/proc/stat", "r", encoding="utf-8") as f:
            first = f.readline().split()
        if first and first[0] == "cpu":
            vals = [int(v) for v in first[1:]]
            idle = vals[3] + (vals[4] if len(vals) > 4 else 0)
            return idle, sum(vals)
    except (OSError, IndexError, ValueError):
        pass
    return None


def fetch_live_state(base_url: str = "http://127.0.0.1:5000") -> Tuple[Optional[Dict[str, Any]], Optional[float]]:
    url = f"{base_url.rstrip('/')}/api/state"
    t0 = time.perf_counter()
    try:
        with urllib.request.urlopen(url, timeout=1.5) as resp:
            if resp.status != 200:
                return None, None
            data = json.loads(resp.read().decode("utf-8"))
        return data, (time.perf_counter() - t0) * 1000.0
    except Exception:
        return None, None


def extract_live_feature_matrices(
    state: Optional[Dict[str, Any]],
    m1_cols: List[str],
    m2_cols: List[str],
    fallback_x1: np.ndarray,
    fallback_x2: np.ndarray,
) -> Tuple[np.ndarray, np.ndarray, List[Dict[str, Any]]]:
    """Dựng ma trận đặc trưng thực tế từ sliding_window_matrix trong /api/state (fallback sang CSV nếu offline)."""
    evals = (state or {}).get("service_evaluations") or {}
    if not evals:
        return fallback_x1[:4], fallback_x2[:4], []

    rows_m1: List[List[float]] = []
    rows_m2: List[List[float]] = []
    svc_summaries: List[Dict[str, Any]] = []
    for sid, ev in evals.items():
        sw = ev.get("sliding_window_matrix") or {}
        flat: Dict[str, float] = {}
        for kpi, stats in sw.items():
            if not isinstance(stats, dict):
                continue
            flat[kpi] = float(stats.get("current", 0.0))
            for stat_k in ("roll_mean", "roll_std", "delta1", "trend_slope", "sustained_ratio"):
                flat[f"{kpi}_{stat_k}"] = float(stats.get(stat_k, 0.0))
        rows_m1.append([flat.get(c, 0.0) for c in m1_cols])
        rows_m2.append([flat.get(c, 0.0) for c in m2_cols])
        m1_d = ev.get("model1") or {}
        m2_d = ev.get("model2") or {}
        m3_d = ev.get("model3") or {}
        svc_summaries.append(
            {
                "service_id": sid,
                "name": ev.get("service_name", sid),
                "eif_score": float(m1_d.get("anomaly_score", 0.0)),
                "sev": str(ev.get("severity_level", "NORMAL")),
                "prob_5m": float(m2_d.get("prob_5m_pct", 0.0)),
                "fc_sev": str(m2_d.get("forecast_level", "NORMAL")),
                "m2_invoked": bool(m3_d.get("invoked", False)),
                "fault": str(m3_d.get("fault_class", "Normal")),
                "conf": float(m3_d.get("confidence_pct", 0.0)),
                "prot": str(ev.get("protection_status", "MONITORING")),
            }
        )
    return np.asarray(rows_m1, dtype=float), np.asarray(rows_m2, dtype=float), svc_summaries


def make_bar(pct: float, width: int = 20) -> str:
    filled = max(0, min(width, int(round((pct / 100.0) * width))))
    return "[" + "#" * filled + "-" * (width - filled) + "]"


def run_live_monitor(
    specs: Dict[str, str],
    model_info: Dict[str, Any],
    eif: Any,
    m1_bundle: Dict[str, Any],
    m2_bundle: Dict[str, Any],
    x1_all: np.ndarray,
    x2_all: np.ndarray,
    interval_s: float = 2.0,
    cycle_ms: float = 2000.0,
    max_iterations: int = 0,
    base_url: str = "http://127.0.0.1:5000",
) -> int:
    """Hiển thị dashboard hiệu năng AI & tài nguyên hệ thống REALTIME ngay trên Terminal."""
    m1_scaler = m1_bundle["scaler"]
    m2_scaler = m2_bundle["scaler"]
    m2_model = m2_bundle["model"]
    m1_cols: List[str] = m1_bundle["feature_names"]
    m2_cols: List[str] = m2_bundle["feature_names"]
    th = m1_bundle["thresholds_4level"]
    th_med, th_high, th_crit = float(th["MEDIUM"]), float(th["HIGH"]), float(th["CRITICAL"])

    idx_100 = np.arange(100) % len(x1_all)
    x1_100 = x1_all[idx_100]
    x2_100 = x2_all[idx_100]
    win_ref = [0.42, 0.45, 0.56, 0.62, 0.68]

    hist_api: Deque[float] = deque(maxlen=30)
    hist_m1: Deque[float] = deque(maxlen=30)
    hist_holt: Deque[float] = deque(maxlen=30)
    hist_m2: Deque[float] = deque(maxlen=30)
    hist_ai_tot: Deque[float] = deque(maxlen=30)
    hist_100_bt: Deque[float] = deque(maxlen=30)
    hist_100_max: Deque[float] = deque(maxlen=30)
    score_windows: Dict[str, Deque[float]] = {}

    clk_tck = float(os.sysconf(os.sysconf_names["SC_CLK_TCK"]))
    prev_host_cpu = read_host_cpu_ticks()
    prev_pid: Optional[int] = None
    prev_proc_ticks: Optional[int] = None
    prev_wall = time.perf_counter()
    start_wall = prev_wall
    tick = 0
    is_tty = sys.stdout.isatty()
    # Warm-up 1 request HTTP để bỏ độ trễ khởi tạo socket lần đầu khỏi thống kê live
    fetch_live_state(base_url)

    try:
        while True:
            tick += 1
            loop_start = time.perf_counter()

            # 1. Lấy trạng thái thực tế từ Backend :5000 + đo HTTP API latency
            state, api_ms = fetch_live_state(base_url)
            if api_ms is not None:
                hist_api.append(api_ms)

            # 2. Đo CPU% & RAM (VmRSS) thực tế của tiến trình app.py và toàn máy chủ
            now_wall = time.perf_counter()
            dt_wall = max(0.05, now_wall - prev_wall)
            cur_host_cpu = read_host_cpu_ticks()
            host_cpu_pct = 0.0
            if prev_host_cpu and cur_host_cpu:
                d_idle = cur_host_cpu[0] - prev_host_cpu[0]
                d_tot = cur_host_cpu[1] - prev_host_cpu[1]
                if d_tot > 0:
                    host_cpu_pct = max(0.0, min(100.0, (1.0 - d_idle / d_tot) * 100.0))
            prev_host_cpu = cur_host_cpu

            be_pid = find_backend_pid()
            be_rss_mb = get_rss_mb(be_pid) if be_pid else 0.0
            be_cpu_pct = 0.0
            if be_pid:
                cur_proc_ticks = read_proc_cpu_ticks(be_pid)
                if be_pid == prev_pid and prev_proc_ticks is not None and cur_proc_ticks is not None:
                    be_cpu_pct = max(0.0, ((cur_proc_ticks - prev_proc_ticks) / clk_tck) / dt_wall * 100.0)
                prev_pid = be_pid
                prev_proc_ticks = cur_proc_ticks
            else:
                prev_pid = None
                prev_proc_ticks = None
            prev_wall = now_wall

            # 3. Chạy đo thực tế pipeline AI trên chính vector sliding-window LIVE hiện tại
            x1_live, x2_live, svc_rows = extract_live_feature_matrices(state, m1_cols, m2_cols, x1_all, x2_all)
            n_live = len(x1_live)

            t0 = time.perf_counter()
            scores_live = eif.anomaly_score(np.arcsinh(m1_scaler.transform(x1_live)))
            m1_ms = (time.perf_counter() - t0) * 1000.0
            hist_m1.append(m1_ms)

            t0 = time.perf_counter()
            for idx_s, sc in enumerate(scores_live):
                sid_k = svc_rows[idx_s]["service_id"] if idx_s < len(svc_rows) else f"s{idx_s}"
                dq = score_windows.setdefault(sid_k, deque(maxlen=5))
                dq.append(float(sc))
                compute_5m_trend_forecast(float(sc), list(dq), th_med, th_high, th_crit, 300.0, 2.0)
            holt_ms = (time.perf_counter() - t0) * 1000.0
            hist_holt.append(holt_ms)

            invoked_idx = [i for i, r in enumerate(svc_rows) if r["m2_invoked"]]
            t0 = time.perf_counter()
            if invoked_idx:
                for i in invoked_idx:
                    m2_model.predict_proba(m2_scaler.transform(x2_live[i : i + 1]))
                m2_ms = (time.perf_counter() - t0) * 1000.0
            else:
                # Chạy 1 mẫu tham chiếu để đo chi phí 1 lần gọi Model 2 nhưng không tính vào tổng bình thường
                m2_model.predict_proba(m2_scaler.transform(x2_live[:1]))
                m2_ref_ms = (time.perf_counter() - t0) * 1000.0
                m2_ms = 0.0
            if invoked_idx:
                m2_ref_ms = m2_ms / len(invoked_idx)
            hist_m2.append(m2_ms)

            ai_tot_ms = m1_ms + holt_ms + m2_ms
            hist_ai_tot.append(ai_tot_ms)

            # 4. Đo song song chiếu mở rộng 100 dịch vụ ngay trên cùng CPU
            t0 = time.perf_counter()
            _ = eif.anomaly_score(np.arcsinh(m1_scaler.transform(x1_100)))
            m1_100_ms = (time.perf_counter() - t0) * 1000.0
            t0 = time.perf_counter()
            for _ in range(100):
                compute_5m_trend_forecast(0.68, win_ref, th_med, th_high, th_crit, 300.0, 2.0)
            holt_100_ms = (time.perf_counter() - t0) * 1000.0
            t0 = time.perf_counter()
            _ = m2_model.predict_proba(m2_scaler.transform(x2_100))
            m2_100_batch_ms = (time.perf_counter() - t0) * 1000.0
            t0 = time.perf_counter()
            for i in range(10):
                m2_model.predict_proba(m2_scaler.transform(x2_100[i : i + 1]))
            m2_10_loop_ms = (time.perf_counter() - t0) * 1000.0

            tot_100_bt = m1_100_ms + holt_100_ms
            tot_100_max = m1_100_ms + holt_100_ms + m2_100_batch_ms
            hist_100_bt.append(tot_100_bt)
            hist_100_max.append(tot_100_max)

            def _stat(dq: Deque[float]) -> Tuple[float, float, float]:
                if not dq:
                    return 0.0, 0.0, 0.0
                a = np.asarray(dq, dtype=float)
                return float(a[-1]), float(np.mean(a)), float(np.percentile(a, 95))

            api_c, api_m, api_p95 = _stat(hist_api)
            m1_c, m1_m, m1_p95 = _stat(hist_m1)
            h_c, h_m, h_p95 = _stat(hist_holt)
            m2_c, m2_m, m2_p95 = _stat(hist_m2)
            tot_c, tot_m, tot_p95 = _stat(hist_ai_tot)
            s100_c, s100_m, s100_p95 = _stat(hist_100_bt)
            s100x_c, s100x_m, s100x_p95 = _stat(hist_100_max)

            uptime_s = int(now_wall - start_wall)
            now_str = datetime.now().strftime("%H:%M:%S")
            sep = "=" * 112
            sub = "-" * 112
            m1i = model_info["model1_eif"]
            m2i = model_info["model2_xgb"]
            rm = model_info["ram_summary_mb"]

            out_lines = []
            if is_tty:
                out_lines.append("\033[2J\033[H")
            out_lines.append(sep)
            out_lines.append(
                f"  AIOPS REALTIME BENCHMARK MONITOR  |  {now_str}  |  Nhịp #{tick:<4d}  |  "
                f"Đã chạy: {uptime_s}s  |  Chu kỳ: {interval_s:.1f}s  |  Ctrl+C để dừng"
            )
            out_lines.append(sep)
            out_lines.append(
                f"  Máy chủ   : {specs['cpu_model']} ({specs['vcpus']} vCPU, RAM {specs['ram_total_gb']}) | CPU-only"
            )
            if be_pid and state is not None:
                out_lines.append(
                    f"  Backend   : ONLINE (PID {be_pid}) | CPU app.py: {be_cpu_pct:5.1f}% | "
                    f"CPU toàn máy: {host_cpu_pct:5.1f}% | RAM app.py (VmRSS): {be_rss_mb:6.1f} MB"
                )
                out_lines.append(
                    f"  HTTP API  : GET /api/state -> hiện tại {api_c:5.2f} ms | mean {api_m:5.2f} ms | "
                    f"p95 {api_p95:5.2f} ms  (mục tiêu NFR-02: < 10 ms)"
                )
            else:
                out_lines.append(
                    f"  Backend   : OFFLINE (đang đo trực tiếp trên dữ liệu thật CSV) | "
                    f"CPU toàn máy: {host_cpu_pct:5.1f}%"
                )
            out_lines.append(
                f"  2 Model AI: EIF (Disk {m1i['disk_mb']:.2f} MB, RAM +{m1i['ram_delta_mb']:.1f} MB, 360 cây)  +  "
                f"XGBoost (Disk {m2i['disk_mb']:.2f} MB, RAM +{m2i['ram_delta_mb']:.1f} MB, 300 cây)  =  +{rm['models_combined']:.1f} MB RAM"
            )
            out_lines.append(sub)
            out_lines.append(
                f"  {'HẠNG MỤC ĐO REALTIME (cửa sổ trượt 30 nhịp)':<46} | {'Hiện tại':>9} | {'Mean':>9} | {'P95':>9} | {'Chiếm chu kỳ 2s':<26}"
            )
            out_lines.append(sub)
            pct_live = (tot_c / cycle_ms) * 100.0
            pct_100_bt = (s100_c / cycle_ms) * 100.0
            pct_100_max = (s100x_c / cycle_ms) * 100.0
            out_lines.append(
                f"  {'1. Model 1 EIF (batch ' + str(n_live) + ' dịch vụ live)':<46} | {m1_c:7.2f}ms | {m1_m:7.2f}ms | {m1_p95:7.2f}ms | "
                f"{make_bar(m1_c / cycle_ms * 100, 14)} {m1_c / cycle_ms * 100:5.2f}%"
            )
            out_lines.append(
                f"  {'2. Dự báo 5m Holt Damped (' + str(n_live) + ' dịch vụ, h=150)':<46} | {h_c:7.2f}ms | {h_m:7.2f}ms | {h_p95:7.2f}ms | "
                f"{make_bar(h_c / cycle_ms * 100, 14)} {h_c / cycle_ms * 100:5.2f}%"
            )
            m2_lbl = f"3. Model 2 XGB ({len(invoked_idx)}/{n_live} gọi | 1 mẫu={m2_ref_ms:.2f}ms)"
            out_lines.append(
                f"  {m2_lbl:<46} | {m2_c:7.2f}ms | {m2_m:7.2f}ms | {m2_p95:7.2f}ms | "
                f"{make_bar(m2_c / cycle_ms * 100, 14)} {m2_c / cycle_ms * 100:5.2f}%"
            )
            out_lines.append(
                f"  {'==> TỔNG PIPELINE AI LIVE (' + str(n_live) + ' dịch vụ)':<46} | {tot_c:7.2f}ms | {tot_m:7.2f}ms | {tot_p95:7.2f}ms | "
                f"{make_bar(pct_live, 14)} {pct_live:5.2f}%"
            )
            out_lines.append(sub)
            out_lines.append(
                f"  {'[Mở rộng 100 dịch vụ] Bình thường (M1+Holt)':<46} | {s100_c:7.2f}ms | {s100_m:7.2f}ms | {s100_p95:7.2f}ms | "
                f"{make_bar(pct_100_bt, 14)} {pct_100_bt:5.2f}%"
            )
            out_lines.append(
                f"  {'[Mở rộng 100 dịch vụ] 10% tấn công (+10 M2 lẻ)':<46} | {s100_c + m2_10_loop_ms:7.2f}ms | {'-':>9} | {'-':>9} | "
                f"{make_bar((s100_c + m2_10_loop_ms) / cycle_ms * 100, 14)} {(s100_c + m2_10_loop_ms) / cycle_ms * 100:5.2f}%"
            )
            out_lines.append(
                f"  {'[Mở rộng 100 dịch vụ] 100% tấn công (M2 batch)':<46} | {s100x_c:7.2f}ms | {s100x_m:7.2f}ms | {s100x_p95:7.2f}ms | "
                f"{make_bar(pct_100_max, 14)} {pct_100_max:5.2f}%"
            )

            if svc_rows:
                out_lines.append(sub)
                out_lines.append(
                    f"  {'DỊCH VỤ LIVE':<30} | {'Model 1 EIF':<17} | {'Dự báo 5m Holt':<18} | {'Model 2 RCA':<22} | {'Trạng thái'}"
                )
                out_lines.append(sub)
                for sr in svc_rows:
                    m1_s = f"{sr['sev']} ({sr['eif_score']:.4f})"
                    m2_s = f"{sr['fc_sev']} ({sr['prob_5m']:5.1f}%)"
                    m3_s = f"{sr['fault']} ({sr['conf']:.1f}%)" if sr["m2_invoked"] else "Đang chờ (Standby)"
                    out_lines.append(
                        f"  {sr['name'][:30]:<30} | {m1_s:<17} | {m2_s:<18} | {m3_s:<22} | {sr['prot']}"
                    )
            out_lines.append(sep)
            print("\n".join(out_lines), flush=True)

            if max_iterations > 0 and tick >= max_iterations:
                return 0
            elapsed = time.perf_counter() - loop_start
            sleep_left = max(0.05, interval_s - elapsed)
            time.sleep(sleep_left)
    except KeyboardInterrupt:
        print("\n[✓] Đã dừng chế độ theo dõi benchmark realtime.")
        return 0


def get_host_specs() -> Dict[str, str]:
    cpu_model = platform.processor() or "Unknown CPU"
    try:
        with open("/proc/cpuinfo", "r", encoding="utf-8") as f:
            for line in f:
                if line.lower().startswith("model name"):
                    cpu_model = line.split(":", 1)[1].strip()
                    break
    except OSError:
        pass

    mem_gb = 0.0
    try:
        with open("/proc/meminfo", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("MemTotal:"):
                    mem_gb = int(line.split()[1]) / (1024.0 * 1024.0)
                    break
    except OSError:
        pass

    return {
        "cpu_model": cpu_model,
        "vcpus": str(os.cpu_count() or 1),
        "ram_total_gb": f"{mem_gb:.2f} GB" if mem_gb else "N/A",
        "os": f"{platform.system()} {platform.release()}",
        "python": platform.python_version(),
        "numpy": np.__version__,
        "scikit_learn": sklearn.__version__,
        "xgboost": xgboost.__version__,
    }


def bench_samples(fn, reps: int) -> Tuple[float, float, float, float]:
    times_ms: List[float] = []
    for _ in range(reps):
        t0 = time.perf_counter()
        fn()
        times_ms.append((time.perf_counter() - t0) * 1000.0)
    arr = np.asarray(times_ms, dtype=float)
    return (
        float(np.mean(arr)),
        float(np.percentile(arr, 50)),
        float(np.percentile(arr, 95)),
        float(np.percentile(arr, 99)),
    )


def bench_live_api(base_url: str = "http://127.0.0.1:5000", reps: int = 10) -> Dict[str, object]:
    url = f"{base_url.rstrip('/')}/api/state"
    times_ms: List[float] = []
    try:
        # Warm-up 1 request
        with urllib.request.urlopen(url, timeout=1.5) as resp:
            if resp.status != 200:
                return {"online": False, "reason": f"HTTP {resp.status}"}
            payload = json.loads(resp.read().decode("utf-8"))
        for _ in range(reps):
            t0 = time.perf_counter()
            with urllib.request.urlopen(url, timeout=1.5) as resp:
                _ = resp.read()
            times_ms.append((time.perf_counter() - t0) * 1000.0)
        arr = np.asarray(times_ms, dtype=float)
        return {
            "online": True,
            "endpoint": url,
            "services_live": len(payload.get("service_evaluations", {})),
            "mean_ms": round(float(np.mean(arr)), 2),
            "p50_ms": round(float(np.percentile(arr, 50)), 2),
            "p95_ms": round(float(np.percentile(arr, 95)), 2),
        }
    except Exception as exc:
        return {"online": False, "reason": type(exc).__name__}


def main() -> int:
    parser = argparse.ArgumentParser(description="Benchmark thực nghiệm AI Pipeline AIOps")
    parser.add_argument("--counts", default="1,4,10,20,50,100,200,500", help="Danh sách số dịch vụ cần đo")
    parser.add_argument("--reps", type=int, default=20, help="Số vòng lặp đo cho mỗi mốc (mặc định: 20)")
    parser.add_argument("--cycle-ms", type=float, default=2000.0, help="Chu kỳ lấy mẫu hệ thống (ms, mặc định: 2000)")
    parser.add_argument("--live", action="store_true", help="Chạy bảng giám sát hiệu năng realtime trên terminal")
    parser.add_argument("--interval", type=float, default=2.0, help="Chu kỳ làm mới chế độ --live (giây, mặc định: 2)")
    parser.add_argument("--iterations", type=int, default=0, help="Số nhịp dừng cho chế độ --live (0 = chạy vô hạn)")
    parser.add_argument("--url", default="http://127.0.0.1:5000", help="Địa chỉ AIOps Backend API")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Xuất kết quả định dạng JSON")
    args = parser.parse_args()

    counts = [int(x.strip()) for x in args.counts.split(",") if x.strip().isdigit() and int(x.strip()) > 0]
    specs = get_host_specs()

    # 1. Đo RAM (VmRSS) theo 3 mốc nạp thực tế
    rss_base = get_rss_mb()
    t_load1 = time.perf_counter()
    m1_bundle = joblib.load(M1_PATH)
    eif = load_eif_from_bundle(m1_bundle)
    m1_load_ms = (time.perf_counter() - t_load1) * 1000.0
    rss_after_m1 = get_rss_mb()

    t_load2 = time.perf_counter()
    m2_bundle = joblib.load(M2_PATH)
    m2_model = m2_bundle["model"]
    m2_model.set_params(n_jobs=1)  # Đúng cấu hình runtime trong app.py
    m2_load_ms = (time.perf_counter() - t_load2) * 1000.0
    rss_after_m2 = get_rss_mb()

    model_info = {
        "model1_eif": {
            "disk_mb": round(M1_PATH.stat().st_size / 1e6, 2),
            "ram_delta_mb": round(max(0.0, rss_after_m1 - rss_base), 2),
            "load_time_ms": round(m1_load_ms, 1),
            "n_features": len(m1_bundle["feature_names"]),
            "n_rotations": len(eif.rotations_),
            "n_estimators_total": sum(len(f.estimators_) for f in eif.forests_),
            "thresholds": m1_bundle.get("thresholds_4level", {}),
        },
        "model2_xgb": {
            "disk_mb": round(M2_PATH.stat().st_size / 1e6, 2),
            "ram_delta_mb": round(max(0.0, rss_after_m2 - rss_after_m1), 2),
            "load_time_ms": round(m2_load_ms, 1),
            "n_features": len(m2_bundle["feature_names"]),
            "n_estimators": int(getattr(m2_model, "n_estimators", 0)),
            "max_depth": int(getattr(m2_model, "max_depth", 0)),
            "n_classes": len(m2_bundle.get("class_names", [])),
            "n_jobs": 1,
        },
        "ram_summary_mb": {
            "base_python": round(rss_base, 1),
            "models_combined": round(max(0.0, rss_after_m2 - rss_base), 1),
            "process_total": round(rss_after_m2, 1),
        },
    }

    # 2. Nạp dữ liệu thật & warm-up bỏ cold-start
    df = pd.read_csv(DATASET_PATH)
    x1_all = df[m1_bundle["feature_names"]].values.astype(float)
    x2_all = df[m2_bundle["feature_names"]].values.astype(float)
    m1_scaler = m1_bundle["scaler"]
    m2_scaler = m2_bundle["scaler"]
    th = m1_bundle["thresholds_4level"]
    th_med, th_high, th_crit = float(th["MEDIUM"]), float(th["HIGH"]), float(th["CRITICAL"])

    sample_win = [0.42, 0.45, 0.56, 0.62, 0.68]
    _ = eif.anomaly_score(np.arcsinh(m1_scaler.transform(x1_all[:4])))
    _ = m2_model.predict_proba(m2_scaler.transform(x2_all[:4]))
    _ = compute_5m_trend_forecast(0.68, sample_win, th_med, th_high, th_crit, 300.0, 2.0)

    if args.live:
        return run_live_monitor(
            specs=specs,
            model_info=model_info,
            eif=eif,
            m1_bundle=m1_bundle,
            m2_bundle=m2_bundle,
            x1_all=x1_all,
            x2_all=x2_all,
            interval_s=max(0.5, float(args.interval)),
            cycle_ms=float(args.cycle_ms),
            max_iterations=max(0, int(args.iterations)),
            base_url=args.url,
        )

    # 3. Benchmark từng quy mô số dịch vụ N
    rows: List[Dict[str, object]] = []
    for n in counts:
        idx = np.arange(n) % len(x1_all)
        x1 = x1_all[idx]
        x2 = x2_all[idx]
        reps = args.reps if n <= 100 else max(8, args.reps // 2)

        m1_mean, m1_p50, m1_p95, m1_p99 = bench_samples(
            lambda x=x1: eif.anomaly_score(np.arcsinh(m1_scaler.transform(x))),
            reps=reps,
        )

        holt_mean, _, holt_p95, _ = bench_samples(
            lambda n_cnt=n: [
                compute_5m_trend_forecast(0.68, sample_win, th_med, th_high, th_crit, 300.0, 2.0)
                for _ in range(n_cnt)
            ],
            reps=reps,
        )

        # Trường hợp 10% dịch vụ bị tấn công đồng thời (thực tế) vs 100% bị tấn công cùng lúc (cực đoan)
        n_10pct = max(1, int(round(n * 0.10)))
        m2_10_mean, _, _, _ = bench_samples(
            lambda x=x2, k=n_10pct: [
                m2_model.predict_proba(m2_scaler.transform(x[i : i + 1])) for i in range(k)
            ],
            reps=reps,
        )
        m2_loop_mean, _, m2_loop_p95, _ = bench_samples(
            lambda x=x2, k=n: [
                m2_model.predict_proba(m2_scaler.transform(x[i : i + 1])) for i in range(k)
            ],
            reps=max(5, reps // 2) if n >= 200 else reps,
        )
        m2_batch_mean, _, m2_batch_p95, _ = bench_samples(
            lambda x=x2: m2_model.predict_proba(m2_scaler.transform(x)),
            reps=reps,
        )

        total_normal_ms = m1_mean + holt_mean
        total_10pct_ms = m1_mean + holt_mean + m2_10_mean
        total_worst_loop_ms = m1_mean + holt_mean + m2_loop_mean
        total_worst_batch_ms = m1_mean + holt_mean + m2_batch_mean

        rows.append(
            {
                "services": n,
                "m1_mean_ms": round(m1_mean, 2),
                "m1_p50_ms": round(m1_p50, 2),
                "m1_p95_ms": round(m1_p95, 2),
                "m1_p99_ms": round(m1_p99, 2),
                "holt_mean_ms": round(holt_mean, 2),
                "holt_p95_ms": round(holt_p95, 2),
                "m2_10pct_loop_ms": round(m2_10_mean, 2),
                "m2_100pct_loop_ms": round(m2_loop_mean, 2),
                "m2_100pct_loop_p95_ms": round(m2_loop_p95, 2),
                "m2_100pct_batch_ms": round(m2_batch_mean, 2),
                "m2_100pct_batch_p95_ms": round(m2_batch_p95, 2),
                "total_normal_ms": round(total_normal_ms, 2),
                "total_10pct_attack_ms": round(total_10pct_ms, 2),
                "total_100pct_loop_ms": round(total_worst_loop_ms, 2),
                "total_100pct_batch_ms": round(total_worst_batch_ms, 2),
                "cycle_budget_normal_pct": round((total_normal_ms / args.cycle_ms) * 100.0, 2),
                "cycle_budget_worst_pct": round((total_worst_loop_ms / args.cycle_ms) * 100.0, 2),
                "throughput_svc_per_sec_normal": round(n / (total_normal_ms / 1000.0), 1),
            }
        )

    live_api = bench_live_api()

    report = {
        "host": specs,
        "models": model_info,
        "cycle_ms": args.cycle_ms,
        "reps": args.reps,
        "scalability": rows,
        "live_api": live_api,
    }

    if args.as_json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0

    line = "=" * 116
    print(line)
    print("BENCHMARK THỰC NGHIỆM PIPELINE AIOPS (MODEL 1 EIF -> HOLT DAMPED 5M -> MODEL 2 XGBOOST RCA)")
    print(line)
    print(
        f"Môi trường : {specs['cpu_model']} ({specs['vcpus']} vCPU, RAM {specs['ram_total_gb']}) | "
        f"{specs['os']} | CPU-only"
    )
    print(
        f"Thư viện   : Python {specs['python']} | numpy {specs['numpy']} | "
        f"scikit-learn {specs['scikit_learn']} | xgboost {specs['xgboost']}"
    )
    print(
        f"Phương pháp: Warm-up bỏ cold-start -> đo bằng time.perf_counter() lặp {args.reps} vòng/mốc "
        f"(dữ liệu thật {len(df)} mẫu, RAM đo qua /proc/self/status VmRSS)"
    )
    print("-" * 116)
    m1i = model_info["model1_eif"]
    m2i = model_info["model2_xgb"]
    rm = model_info["ram_summary_mb"]
    print(
        f"Model 1 (EIF)     : Disk={m1i['disk_mb']:5.2f} MB | RAM=+{m1i['ram_delta_mb']:5.1f} MB | "
        f"Load={m1i['load_time_ms']:6.1f} ms | {m1i['n_features']} features | "
        f"{m1i['n_estimators_total']} cây ({m1i['n_rotations']} phép quay QR)"
    )
    print(
        f"Model 2 (XGBoost) : Disk={m2i['disk_mb']:5.2f} MB | RAM=+{m2i['ram_delta_mb']:5.1f} MB | "
        f"Load={m2i['load_time_ms']:6.1f} ms | {m2i['n_features']} features | "
        f"{m2i['n_estimators']} cây (max_depth={m2i['max_depth']}, {m2i['n_classes']} lớp, n_jobs=1)"
    )
    print(
        f"Tổng bộ nhớ RAM   : Python nền={rm['base_python']:.1f} MB | Riêng 2 model=+{rm['models_combined']:.1f} MB | "
        f"Tổng tiến trình={rm['process_total']:.1f} MB"
    )
    print("-" * 116)
    header = (
        f"{'N_svc':>5} | {'M1 mean / p95':>15} | {'Holt 5m':>8} | {'M2 10%':>8} | "
        f"{'M2 100% (lẻ)':>12} | {'M2 100% (batch)':>15} | {'Tổng BT (%2s)':>16} | {'Tổng 100% (%2s)':>17}"
    )
    print(header)
    print("-" * 116)
    for r in rows:
        print(
            f"{r['services']:5d} | {r['m1_mean_ms']:6.2f} / {r['m1_p95_ms']:6.2f} | "
            f"{r['holt_mean_ms']:6.2f}ms | {r['m2_10pct_loop_ms']:6.2f}ms | "
            f"{r['m2_100pct_loop_ms']:10.2f}ms | {r['m2_100pct_batch_ms']:13.2f}ms | "
            f"{r['total_normal_ms']:6.2f}ms ({r['cycle_budget_normal_pct']:4.1f}%) | "
            f"{r['total_100pct_loop_ms']:7.2f}ms ({r['cycle_budget_worst_pct']:4.1f}%)"
        )
    print("-" * 116)
    if live_api.get("online"):
        print(
            f"HTTP Live API     : GET /api/state ({live_api['services_live']} dịch vụ) -> "
            f"mean={live_api['mean_ms']:.2f} ms | p50={live_api['p50_ms']:.2f} ms | p95={live_api['p95_ms']:.2f} ms"
        )
    else:
        print(
            f"HTTP Live API     : Backend :5000 chưa chạy ({live_api.get('reason')}) — bỏ qua mục đo HTTP live"
        )
    print(line)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
