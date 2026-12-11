#!/usr/bin/env python3
"""
AIOps Command Center Server (172.20.20.55:5000 / localhost:5000).
Trung tâm Chỉ huy Giám sát, Dự báo Suy giảm & Tự động Ứng phó Sự cố Hướng Dịch vụ — 100% DỮ LIỆU THẬT.

Kiến trúc chuẩn hóa:
  1. Thu thập 100% Thời gian thực qua `RealContainerlabTelemetryCollector` (Single Source of Truth):
     - Đo trực tiếp 6 Thông số SLA (`latency`, `jitter`, `packet_loss`, `throughput`, `response_time`, `uptime`)
       từ Data-Plane Active Probe (`firewall` -> `192.168.10.x:port`) + Kernel Per-Port Accounting + Prometheus (2s).
     - Hoàn toàn 100% thời gian thực — không có chế độ giả lập hay nút kích hoạt kịch bản trên giao diện.
  2. Nạp trực tiếp 2 Mô hình AI huấn luyện từ dataset 100% thực nghiệm:
     - Bước 1 — Model 1 (`ai/models/model1_eif_detector.pkl`, EIF 18 đặc trưng trượt + `thresholds_4level`):
       Đánh giá sức khỏe hiện tại theo 4 mức độ (`NORMAL`, `MEDIUM`, `HIGH`, `CRITICAL`).
     - Bước 2 — Công thức Chuỗi thời gian 5 phút (`compute_5m_trend_forecast`):
       Dự báo 4 mức độ tương lai & lọc gai nhiễu thoáng qua (TransientSpike).
     - Bước 3 — Model 2 (`ai/models/model2_rca_classifier.pkl`, XGBoost 36 đặc trưng trượt + `confidence_threshold=0.70`):
       Phân loại nguyên nhân gốc 5 lớp (`Normal`, `SynFlood`, `HttpFlood`, `SshBruteforce`, `PortScan`)
       hoặc `Unknown_Anomaly` nếu độ tự tin < 70% / dịch vụ sập không có lưu lượng tấn công.
  3. Vòng lặp khép kín Tự động Ứng phó (Closed-Loop Real Auto-Remediation):
     - Tự động nhận diện kể cả khi chạy tấn công từ Terminal bên ngoài!
     - Thực thi lệnh `iptables` thật (Firewall cho North-South & Host cho East-West PortScan).
     - Hồi phục tự nhiên về `Bình thường (NORMAL)` sau vài giây khi gói tin tấn công bị chặn thật.
"""

import json
import mimetypes
import os
import sys
import threading
import time
import urllib.parse
from datetime import datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import joblib
import numpy as np
import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent.parent
BACKEND_DIR = Path(__file__).resolve().parent
FRONTEND_DIR = BACKEND_DIR.parent / "frontend"
sys.path.insert(0, str(PROJECT_ROOT / "ai" / "collector"))
sys.path.insert(0, str(PROJECT_ROOT / "ai"))
sys.path.insert(0, str(BACKEND_DIR))

import eif_model  # noqa: F401, E402
from eif_model import ExtendedIsolationForest, load_eif_from_bundle  # noqa: F401, E402
from prepare_two_stage_datasets import (  # noqa: E402
    KEY_TIMESERIES_KPIS,
    SERVICE_CORE_KPIS,
    compute_5m_trend_forecast,
    compute_severity_level,
    compute_sustained_thresholds,
)
from database import AIOpsDatabase  # noqa: E402
from auth import (  # noqa: E402
    check_login_rate_limit,
    clear_login_failures,
    create_token,
    extract_bearer_token,
    password_fingerprint,
    record_login_failure,
    revoke_token,
    verify_password,
    verify_token,
)

from remediation import (  # noqa: E402
    build_service_remediation_plan,
    ensure_background_normal_traffic,
    execute_oob_rollback,
    execute_service_remediation,
    execute_service_rollback,
    is_containerlab_running,
    is_lab_dataplane_ready,
    stop_active_attack_processes,
)
from telemetry import RealContainerlabTelemetryCollector  # noqa: E402
from notifier import TelegramChatOpsNotifier  # noqa: E402

DIST_DIR = FRONTEND_DIR / "dist"
MODELS_DIR = PROJECT_ROOT / "ai" / "models"
DATASET_PATH = PROJECT_ROOT / "ai" / "dataset" / "aiops_network_dataset.csv"

SEVERITY_LABELS_VI = {
    "NORMAL": "Bình thường",
    "MEDIUM": "Trung bình",
    "HIGH": "Cao",
    "CRITICAL": "Nghiêm trọng",
}


class AIOpsStateEngine:
    def __init__(self) -> None:
        print("[*] Đang nạp 2 Mô hình AI (Model 1: EIF & Model 2: XGBoost RCA) từ ai/models/ ...")
        self.m1_bundle = joblib.load(MODELS_DIR / "model1_eif_detector.pkl")
        self.m1_model: ExtendedIsolationForest = load_eif_from_bundle(self.m1_bundle)
        self.m2_rca_bundle = joblib.load(MODELS_DIR / "model2_rca_classifier.pkl")
        # Tối ưu suy luận thời gian thực trên mẫu nhỏ: tắt đa luồng overhead của XGBoost (nhanh hơn ~10x)
        try:
            self.m2_rca_bundle["model"].set_params(n_jobs=1)
        except Exception:
            pass

        t4 = self.m1_bundle.get("thresholds_4level", {})
        self.m1_default_th_high = round(float(t4.get("HIGH", self.m1_model.threshold_)), 4)
        self.m1_default_th_med = round(float(t4.get("MEDIUM", max(0.46, self.m1_default_th_high - 0.06))), 4)
        self.m1_default_th_crit = round(float(t4.get("CRITICAL", min(0.85, self.m1_default_th_high + 0.05))), 4)
        self.m2_default_conf_pct = round(float(self.m2_rca_bundle.get("confidence_threshold", 0.70)) * 100.0, 1)

        self.m1_th_med = self.m1_default_th_med
        self.m1_th_high = self.m1_default_th_high
        self.m1_th_crit = self.m1_default_th_crit
        self.m2_conf_threshold = self.m2_default_conf_pct / 100.0
        self.forecast_critical_pct = 80.0

        print(
            f"[✓] Model 1 EIF sẵn sàng ({len(self.m1_bundle['feature_names'])} features | "
            f"Ngưỡng chuẩn .pkl: MED={self.m1_default_th_med}, HIGH={self.m1_default_th_high}, CRIT={self.m1_default_th_crit})"
        )
        print(
            f"[✓] Model 2 XGBoost RCA sẵn sàng ({len(self.m2_rca_bundle['feature_names'])} features | "
            f"Lớp: {list(self.m2_rca_bundle.get('class_names', []))} | Ngưỡng tự tin chuẩn: {self.m2_default_conf_pct:.1f}%)"
        )

        # Nạp ngưỡng `sustained_ratio` từ ĐÚNG các mẫu Normal sạch (loại bỏ TransientSpike)
        # dùng cùng hàm `compute_sustained_thresholds` với bộ tạo dataset để đồng nhất 100%!
        self.df = pd.read_csv(DATASET_PATH).replace([np.inf, -np.inf], np.nan).fillna(0.0)
        if "severity_level" in self.df.columns:
            clean_normal = self.df[(self.df["label"] == "Normal") & (self.df["severity_level"] == "NORMAL")]
        else:
            clean_normal = self.df[self.df["label"] == "Normal"]
        self.baseline_medians, self.sustained_thresholds = compute_sustained_thresholds(clean_normal)
        print(f"[✓] Ngưỡng sustained_ratio đồng bộ: {self.sustained_thresholds}")

        self.db = AIOpsDatabase(
            ai_defaults={
                "m1_threshold_medium": self.m1_default_th_med,
                "m1_threshold_high": self.m1_default_th_high,
                "m1_threshold_critical": self.m1_default_th_crit,
                "forecast_threshold_pct": 60.0,
                "forecast_critical_pct": 80.0,
                "m2_confidence_threshold_pct": self.m2_default_conf_pct,
            }
        )
        sys_cfg = self.db.get_system_settings()

        self.prom_url = os.environ.get("PROMETHEUS_URL", "http://127.0.0.1:9090")
        self.collector = RealContainerlabTelemetryCollector(prom_url=self.prom_url)

        self.lab_running = is_containerlab_running()
        self.dataplane_ready = is_lab_dataplane_ready() if self.lab_running else False
        if self.lab_running and self.dataplane_ready:
            ensure_background_normal_traffic()
            self.collector.ensure_services_registered(list(self.db.services_cache))

        self.tick_counter = 0
        self._sync_runtime_from_settings_unlocked(sys_cfg)

        # Cửa sổ trượt 5 bước riêng cho từng dịch vụ
        self.service_windows: Dict[str, List[Dict[str, float]]] = {}
        self.service_score_windows: Dict[str, List[float]] = {}

        # Quản lý luật bảo vệ, chờ phê duyệt, leo thang & hồi phục (Auto-Resolved)
        self.active_service_rules: Dict[str, Dict[str, Any]] = {}
        self.pending_approvals: Dict[str, Dict[str, Any]] = {}
        self.incident_cooldown: Dict[str, float] = {}
        self.spike_log_cooldown: Dict[str, float] = {}
        self.dismissed_cooldown: Dict[str, float] = {}
        self.alerted_services: Dict[str, Dict[str, Any]] = {}

        self.notifier = TelegramChatOpsNotifier(
            on_approve=self._tg_approve_callback,
            on_dismiss=self._tg_dismiss_callback,
            on_rollback=self._tg_rollback_callback,
            get_status_summary=self._tg_status_summary,
            get_pending_summary=self._tg_pending_summary,
        )
        self.notifier.apply_runtime_settings(sys_cfg)

        self.audit_logs: List[Dict[str, Any]] = list(self.db.remediations_cache) or [
            {
                "time": datetime.now().strftime("%H:%M:%S"),
                "service_id": "ALL_SERVICES",
                "scenario": "SystemInit",
                "trigger": "SYSTEM",
                "fault_class": "Normal",
                "confidence": "100%",
                "target": "aiops-server (172.20.20.55)",
                "action": "Đã nạp 2 Model AI (EIF + XGBoost RCA) và kích hoạt thu thập 100% dữ liệu thật",
                "status": "READY",
            }
        ]
        self.alertmanager_webhooks: List[Dict[str, Any]] = []
        self.performance_history: List[Dict[str, Any]] = []
        self._lock = threading.Lock()
        self.latest_state: Dict[str, Any] = {}

        # Khởi tạo lịch sử ban đầu bằng mẫu đo thực tế ngay lúc khởi động
        now_dt = datetime.now()
        init_services = list(self.db.services_cache)
        if self.lab_running and self.dataplane_ready:
            # 2 bước warmup nhẹ để có delta bộ đếm kernel thực tế ngay lúc khởi động
            self.collector.sample_all_services(init_services)
            time.sleep(0.5)
            init_sample = self.collector.sample_all_services(init_services)
        else:
            init_sample = (False, {}, {})

        for i in range(6):
            t_str = (now_dt - timedelta(seconds=(5 - i) * 2)).strftime("%H:%M:%S")
            self.latest_state = self._step_all_services_unlocked(
                custom_time=t_str,
                prefetched_sample=init_sample,
                allow_remediation=False,
            )

        self._bg_thread = threading.Thread(target=self._background_telemetry_loop, daemon=True)
        self._bg_thread.start()

    def _background_telemetry_loop(self) -> None:
        loop_idx = 0
        while True:
            t0 = time.monotonic()
            loop_idx += 1
            try:
                # Chỉ kiểm tra `docker inspect/ip` mỗi 5 chu kỳ (10s) để tránh spawn thêm `docker exec` liên tục
                if loop_idx % 5 == 1 or not self.dataplane_ready:
                    lab_up = is_containerlab_running()
                    dp_ready = is_lab_dataplane_ready() if lab_up else False
                else:
                    lab_up = self.lab_running
                    dp_ready = self.dataplane_ready

                with self._lock:
                    services_snapshot = [dict(s) for s in self.db.services_cache]

                if lab_up and dp_ready:
                    ensure_background_normal_traffic()
                    sample = self.collector.sample_all_services(services_snapshot)
                else:
                    sample = (False, {}, {})

                # Tính toàn bộ Cửa sổ trượt + Batch EIF + XGBoost NGOÀI self._lock -> `/api/state` luôn < 3ms!
                precomputed = self._compute_evaluations_no_lock(
                    services_snapshot, sample, lab_up, dp_ready
                )

                actions_to_run: List[Tuple[Dict[str, Any], Dict[str, Any], str, str, str, str]] = []
                notify_events: List[Tuple[str, Dict[str, Any]]] = []
                with self._lock:
                    self.lab_running = lab_up
                    self.dataplane_ready = dp_ready
                    self.latest_state, actions_to_run, notify_events = self._commit_step_unlocked(
                        services_snapshot=services_snapshot,
                        sample=sample,
                        service_evaluations=precomputed,
                        allow_remediation=True,
                    )

                # Thực thi `docker exec iptables` và đẩy Telegram NGOÀI lock để tuyệt đối không làm đứng Web UI!
                for srv_doc, plan, conf_str, mode, result_id, actor in actions_to_run:
                    self._run_remediation_async(srv_doc, plan, conf_str, mode, result_id, actor=actor)
                self._dispatch_notify_events(notify_events)
            except Exception as exc:
                print(f"[!] Lỗi vòng lặp thu thập dữ liệu thật: {exc}")

            elapsed = time.monotonic() - t0
            if elapsed < 2.0:
                time.sleep(2.0 - elapsed)

    def _build_sliding_window_row_for_service(
        self, sid: str, instant_kpis: Dict[str, float], window_size: int = 5
    ) -> Dict[str, float]:
        """
        Cập nhật buffer cửa sổ trượt 5 bước của dịch vụ `sid` và tính đủ 36 đặc trưng trượt
        (6 SLA KPIs x 6 đại lượng: current, roll_mean, roll_std, delta1, trend_slope, sustained_ratio).
        """
        win = self.service_windows.setdefault(sid, [])
        win.append(dict(instant_kpis))
        if len(win) > window_size:
            win[:] = win[-window_size:]

        full_row = dict(instant_kpis)
        for kpi in KEY_TIMESERIES_KPIS:
            series = [float(item.get(kpi, 0.0)) for item in win]
            while len(series) < window_size:
                series.insert(0, series[0] if series else 0.0)
            arr = np.array(series, dtype=float)

            roll_mean = float(np.mean(arr))
            roll_std = float(np.std(arr))
            delta_1 = float(arr[-1] - arr[-2])
            trend_slope = float((arr[-1] - arr[0]) / max(1, window_size - 1))

            thr = self.sustained_thresholds.get(kpi, 0.0)
            if kpi == "uptime":
                sustained_ratio = float(np.mean(arr < thr))
            else:
                sustained_ratio = float(np.mean(arr > thr))

            full_row[f"{kpi}_roll_mean"] = round(roll_mean, 4)
            full_row[f"{kpi}_roll_std"] = round(roll_std, 4)
            full_row[f"{kpi}_delta1"] = round(delta_1, 4)
            full_row[f"{kpi}_trend_slope"] = round(trend_slope, 4)
            full_row[f"{kpi}_sustained_ratio"] = round(sustained_ratio, 4)

        return full_row

    def _evaluate_single_service(
        self,
        service: Dict[str, Any],
        feat_row: Dict[str, float],
        precomputed_eif_score: float | None = None,
    ) -> Dict[str, Any]:
        """
        Chạy thật 2 Mô hình AI + Công thức Dự báo 5m trên vector đặc trưng cửa sổ trượt 36 chiều đo thật 100%.
        """
        sid = service["service_id"]

        # --- BƯỚC 1: MODEL 1 (Extended Isolation Forest - 18 features trượt) ---
        m1_cols: List[str] = self.m1_bundle["feature_names"]
        if precomputed_eif_score is not None:
            eif_score = float(precomputed_eif_score)
        else:
            x_m1 = np.array([[float(feat_row.get(c, 0.0)) for c in m1_cols]])
            x_m1_s = np.arcsinh(self.m1_bundle["scaler"].transform(x_m1))
            eif_score = float(self.m1_model.anomaly_score(x_m1_s)[0])

        svc_policy = self.db.get_effective_service_policy(sid)
        th_med = float(svc_policy["m1_threshold_medium"])
        th_high = float(svc_policy["m1_threshold_high"])
        th_crit = float(svc_policy["m1_threshold_critical"])
        m2_conf_thr = max(0.50, min(0.95, float(svc_policy["m2_confidence_threshold_pct"]) / 100.0))

        # Độ duy trì trên cửa sổ trượt 5 bước:
        #   - 1-2 bước (max_sustained <= 0.40, ~2-4 giây gai nhiễu thoáng qua như 05_transient_spike.sh)
        #     -> giữ mức MEDIUM để chống báo động giả!
        #   - Từ 3 bước trở lên (max_sustained >= 0.60, >= 6 giây duy trì) -> đánh giá đúng mức HIGH/CRITICAL.
        max_sustained = float(
            max(feat_row.get(f"{k}_sustained_ratio", 0.0) for k in SERVICE_CORE_KPIS)
        )
        if max_sustained <= 0.40 and eif_score >= th_high:
            effective_score = min(th_high - 0.012, max(th_med + 0.008, eif_score * 0.90))
        else:
            effective_score = eif_score

        severity_level = compute_severity_level(effective_score, th_med, th_high, th_crit)
        m1_degraded = severity_level in ("HIGH", "CRITICAL")

        # Lưu lịch sử điểm Model 1 của dịch vụ để tính Công thức Dự báo Xu hướng 5 phút
        score_win = self.service_score_windows.setdefault(sid, [])
        score_win.append(effective_score)
        if len(score_win) > 5:
            score_win[:] = score_win[-5:]

        # --- BƯỚC 2: CÔNG THỨC HOLT'S DAMPED LINEAR TREND (GARDNER & MCKENZIE, 1985 · H=300s, Δt=2s, h=150) ---
        forecast_score, forecast_level, formula_prob_pct = compute_5m_trend_forecast(
            current_score=effective_score,
            window_scores=score_win,
            th_med=th_med,
            th_high=th_high,
            th_crit=th_crit,
            horizon_seconds=300.0,
            sample_interval_seconds=2.0,
        )

        thr_pct = round(float(svc_policy["forecast_threshold_pct"]), 1)
        crit_pct = round(max(thr_pct + 5.0, float(svc_policy["forecast_critical_pct"])), 1)
        if max_sustained <= 0.40:
            prob_5m_pct = min(formula_prob_pct, 18.0)
            forecast_level = "NORMAL"
        else:
            prob_5m_pct = round(formula_prob_pct, 2)
            if prob_5m_pct >= crit_pct:
                forecast_level = "CRITICAL"
            elif prob_5m_pct >= thr_pct:
                forecast_level = "HIGH"

        is_sustained = bool(prob_5m_pct >= thr_pct and forecast_level in ("HIGH", "CRITICAL"))

        # --- CỔNG ĐIỀU PHỐI (Policy Gate) ---
        trigger_m3 = bool(m1_degraded and is_sustained)

        # --- BƯỚC 3: MODEL 2 (XGBoost Multi-class RCA - 36 features trượt) ---
        m2_rca_cols: List[str] = self.m2_rca_bundle["feature_names"]
        class_names = list(
            self.m2_rca_bundle.get("class_names") or self.m2_rca_bundle["label_encoder"].classes_
        )

        if trigger_m3:
            x_m2_rca = np.array([[float(feat_row.get(c, 0.0)) for c in m2_rca_cols]])
            x_m2_rca_s = self.m2_rca_bundle["scaler"].transform(x_m2_rca)
            probs_m2_rca = self.m2_rca_bundle["model"].predict_proba(x_m2_rca_s)[0]
            class_probs = {cls: round(float(p) * 100.0, 2) for cls, p in zip(class_names, probs_m2_rca)}
            # Nếu dịch vụ thật sự ngừng phản hồi hoàn toàn (uptime ~ 0%) mà không có lưu lượng tấn công,
            # không chặn nhầm bằng iptables -> báo Unknown_Anomaly để quản trị viên kiểm tra tiến trình dịch vụ.
            if float(feat_row.get("uptime_roll_mean", 100.0)) <= 5.0 and float(feat_row.get("throughput_roll_mean", 0.0)) < 2.0:
                fault_class = "Unknown_Anomaly"
                confidence = 0.0
            else:
                pred_idx = int(np.argmax(probs_m2_rca))
                best_p = float(probs_m2_rca[pred_idx])
                best_cls = str(class_names[pred_idx])

                if best_cls == "Normal":
                    non_normal = [
                        (i, float(p))
                        for i, (c, p) in enumerate(zip(class_names, probs_m2_rca))
                        if c != "Normal"
                    ]
                    if non_normal:
                        pred_idx, best_p = max(non_normal, key=lambda x: x[1])
                        best_cls = str(class_names[pred_idx])

                if best_p < m2_conf_thr:
                    fault_class = "Unknown_Anomaly"
                else:
                    fault_class = best_cls
                confidence = round(best_p * 100.0, 2)
            # Truy vết ĐỘNG IP tấn công thực tế từ bộ đếm kernel `AIOPS_ACCT_IN` (hỗ trợ cả 3 phía Internet/Branch/LAN)
            if fault_class in ("SynFlood", "HttpFlood", "SshBruteforce", "PortScan"):
                det_ips, target_ov = self.collector.detect_attacker_ips(fault_class, service)
            else:
                det_ips, target_ov = None, None
            remediation_plan = build_service_remediation_plan(
                fault_class, service, attacker_ips=det_ips, target_override=target_ov
            )
        else:
            class_probs = {cls: (100.0 if cls == "Normal" else 0.0) for cls in class_names}
            fault_class = "Normal (Standby)"
            confidence = 0.0
            remediation_plan = build_service_remediation_plan("Normal", service)
            if severity_level == "MEDIUM":
                remediation_plan["action_code"] = "SUPPRESSED_TRANSIENT_SPIKE"
                remediation_plan["title"] = (
                    f"Cửa sổ trượt phát hiện dao động thoáng qua mức Trung bình, Dự báo 5m tự hồi phục về Bình thường ({prob_5m_pct:.1f}%) -> Không chặn!"
                )

        metrics_6 = {k: round(float(feat_row.get(k, 0.0)), 2) for k in SERVICE_CORE_KPIS}
        sliding_matrix = {
            k: {
                "current": round(float(feat_row.get(k, 0.0)), 3),
                "roll_mean": round(float(feat_row.get(f"{k}_roll_mean", 0.0)), 3),
                "roll_std": round(float(feat_row.get(f"{k}_roll_std", 0.0)), 3),
                "delta1": round(float(feat_row.get(f"{k}_delta1", 0.0)), 3),
                "trend_slope": round(float(feat_row.get(f"{k}_trend_slope", 0.0)), 3),
                "sustained_ratio": round(float(feat_row.get(f"{k}_sustained_ratio", 0.0)), 3),
            }
            for k in SERVICE_CORE_KPIS
        }
        active_rule = self.active_service_rules.get(sid)
        pending_rule = self.pending_approvals.get(sid)

        return {
            "service_id": sid,
            "service_name": service["service_name"],
            "service_type": service.get("service_type", "HTTP"),
            "host_node": service.get("host_node", "service-server"),
            "zone": service.get("zone", "HQ_SERVER_FARM"),
            "address": service.get("address", "192.168.10.10"),
            "oob_ip": service.get("oob_ip", "172.20.20.21"),
            "port": int(service.get("port", 80)),
            "check_interval": service.get("check_interval", "2s"),
            "description": service.get("description", ""),
            "status": severity_level,
            "severity_level": severity_level,
            "severity_label_vi": SEVERITY_LABELS_VI.get(severity_level, severity_level),
            "protection_status": (
                "PROTECTED" if active_rule else ("PENDING_APPROVAL" if pending_rule else "MONITORING")
            ),
            "active_rule": active_rule,
            "pending_rule": pending_rule,
            "alert_rule": {
                "has_custom_rule": bool(svc_policy["has_custom_rule"]),
                "is_active": bool(svc_policy["is_active"]),
                "response_mode": svc_policy["response_mode"],
                "effective_response_mode": svc_policy["effective_response_mode"],
            },
            "impact_description": remediation_plan["title"],
            "metrics": metrics_6,
            "sliding_window_matrix": sliding_matrix,
            "sliding_window_summary": {
                "latency_roll_mean": feat_row.get("latency_roll_mean", 0.0),
                "response_time_roll_mean": feat_row.get("response_time_roll_mean", 0.0),
                "throughput_roll_mean": feat_row.get("throughput_roll_mean", 0.0),
                "uptime_roll_mean": feat_row.get("uptime_roll_mean", 100.0),
            },
            "model1": {
                "algorithm": "Extended Isolation Forest (18 features trượt · Dữ liệu thật)",
                "feature_count": len(m1_cols),
                "anomaly_score": round(effective_score, 4),
                "threshold": round(th_high, 4),
                "thresholds_4level": {
                    "MEDIUM": round(th_med, 4),
                    "HIGH": round(th_high, 4),
                    "CRITICAL": round(th_crit, 4),
                },
                "severity_level": severity_level,
                "severity_label_vi": SEVERITY_LABELS_VI.get(severity_level, severity_level),
                "is_degraded": m1_degraded,
            },
            "model2": {
                "algorithm": "Holt's Damped Linear Trend (Gardner & McKenzie, 1985 · H=300s, Δt=2s, h=150)",
                "feature_count": 5,
                "horizon_seconds": 300,
                "sample_interval_seconds": 2,
                "horizon_steps": 150,
                "forecast_score": forecast_score,
                "forecast_level": forecast_level,
                "forecast_label_vi": SEVERITY_LABELS_VI.get(forecast_level, forecast_level),
                "prob_5m_pct": round(prob_5m_pct, 2),
                "threshold_pct": thr_pct,
                "critical_pct": crit_pct,
                "is_sustained": is_sustained,
            },
            "policy_gate": {
                "trigger_model3": trigger_m3,
                "auto_pilot": svc_policy["effective_response_mode"] == "AUTO_PILOT",
                "response_mode": svc_policy["effective_response_mode"],
                "rule_active": bool(svc_policy["is_active"]),
                "rule_source": "SERVICE_CUSTOM" if svc_policy["has_custom_rule"] else "GLOBAL_DEFAULT",
                "reason": (
                    f"KÍCH HOẠT MODEL 2 RCA (Hiện tại: {SEVERITY_LABELS_VI.get(severity_level)} · Dự báo 5m: {SEVERITY_LABELS_VI.get(forecast_level)} {prob_5m_pct:.1f}%)"
                    if trigger_m3
                    else (
                        f"CHẶN BÁO ĐỘNG GIẢ (Hiện tại mức {SEVERITY_LABELS_VI.get(severity_level)} nhưng Dự báo 5m về Bình thường {prob_5m_pct:.1f}%)"
                        if severity_level == "MEDIUM"
                        else "BÌNH THƯỜNG (6 thông số SLA của dịch vụ đạt chuẩn)"
                    )
                ),
            },
            "model3": {
                "algorithm": "Model 2 · XGBoost Multi-class RCA (36 features trượt · Dữ liệu thật)",
                "feature_count": len(m2_rca_cols),
                "invoked": trigger_m3,
                "fault_class": fault_class,
                "confidence_pct": confidence,
                "confidence_threshold_pct": round(m2_conf_thr * 100.0, 1),
                "class_probabilities": class_probs,
                "remediation": {
                    "target_node": remediation_plan["target_node"],
                    "oob_ip": remediation_plan["oob_ip"],
                    "attacker_ip": remediation_plan.get("attacker_ip", "-"),
                    "action_code": remediation_plan["action_code"],
                    "title": remediation_plan["title"],
                    "command": remediation_plan["command"],
                },
                "_full_plan": remediation_plan,
            },
        }

    def _process_realtime_policy_actions_unlocked(
        self, service_evaluations: Dict[str, Dict[str, Any]]
    ) -> Tuple[
        List[Tuple[Dict[str, Any], Dict[str, Any], str, str, str, str]],
        List[Tuple[str, Dict[str, Any]]],
    ]:
        """
        Tự động điều phối ứng phó + Chính sách Leo thang L1 -> L2 -> L3 + Auto-Resolved.
        Trả về `(actions_to_run, notify_events)` để thực thi `iptables` & Telegram NGOÀI lock.
        """
        now_ts = time.time()
        actions_to_run: List[Tuple[Dict[str, Any], Dict[str, Any], str, str, str, str]] = []
        notify_events: List[Tuple[str, Dict[str, Any]]] = []

        # 1) Kiểm tra Leo thang Tầng 2 (L2) và Tầng 3 (L3) cho các sự cố đang chờ phê duyệt
        for sid, p in list(self.pending_approvals.items()):
            ev = service_evaluations.get(sid)
            if not ev:
                continue
            svc_pol_p = self.db.get_effective_service_policy(sid)
            if not svc_pol_p["is_active"]:
                self.pending_approvals.pop(sid, None)
                notify_events.append(
                    (
                        "sync_pending",
                        {
                            "service_id": sid,
                            "note": f"🔕 Đã tắt giám sát cảnh báo cho dịch vụ lúc {datetime.now().strftime('%H:%M:%S')}",
                        },
                    )
                )
                continue
            sev = ev.get("severity_level", "NORMAL")
            srv_doc = next((s for s in self.db.services_cache if s["service_id"] == sid), p)

            if sev == "NORMAL":
                p["normal_streak"] = int(p.get("normal_streak", 0)) + 1
                if p["normal_streak"] >= int(getattr(self, "auto_resolved_cycles", 2)):
                    self.pending_approvals.pop(sid, None)
                    notify_events.append(
                        (
                            "sync_pending",
                            {
                                "service_id": sid,
                                "note": f"🟢 Dịch vụ đã tự hồi phục về NORMAL lúc {datetime.now().strftime('%H:%M:%S')}",
                            },
                        )
                    )
                continue

            p["normal_streak"] = 0
            if sev not in ("HIGH", "CRITICAL"):
                continue

            elapsed = now_ts - float(p.get("created_ts", now_ts))
            p["severity_level"] = sev

            if elapsed >= self.notifier.l2_seconds and not p.get("l2_notified"):
                p["l2_notified"] = True
                p["escalation_tier"] = "L2"
                target_str = f"{srv_doc['service_name']} ({srv_doc['address']}:{srv_doc['port']})"
                action_str = (
                    f"[LEO THANG TẦNG 2] Quá {int(elapsed)}s chưa có phản hồi cho {p['fault_class']} "
                    f"— đã gửi cảnh báo leo thang L2"
                )
                self.audit_logs.insert(
                    0,
                    {
                        "time": datetime.now().strftime("%H:%M:%S"),
                        "service_id": sid,
                        "scenario": p["fault_class"],
                        "trigger": "ESCALATION_L2",
                        "fault_class": p["fault_class"],
                        "confidence": p["confidence"],
                        "target": target_str,
                        "action": action_str,
                        "status": "ESCALATED",
                        "actor": "Escalation-L2",
                    },
                )
                self.audit_logs = self.audit_logs[:200]
                self.db.record_remediation_action(
                    result_id=p.get("result_id", "escalation_l2"),
                    service_id=sid,
                    scenario=p["fault_class"],
                    trigger_mode="ESCALATION_L2",
                    fault_class=p["fault_class"],
                    confidence=p["confidence"],
                    target_device=target_str,
                    action_text=action_str,
                    status="ESCALATED",
                    actor="Escalation-L2",
                )
                notify_events.append(("escalation_l2", {"item": dict(p), "elapsed_s": int(elapsed)}))

            if elapsed >= self.notifier.l3_seconds and not p.get("l3_handled"):
                p["l3_handled"] = True
                p["escalation_tier"] = "L3"
                plan = p.get("remediation") or {}
                conf_pct = float(p.get("confidence_pct", 0.0))
                l3_auto = bool(getattr(self, "l3_auto_mitigate", True))
                l3_min_conf = float(getattr(self, "l3_min_confidence_pct", 80.0))
                can_auto_protect = (
                    l3_auto
                    and p.get("fault_class") != "Unknown_Anomaly"
                    and conf_pct >= l3_min_conf
                    and bool(plan.get("apply_cmds"))
                )
                if can_auto_protect:
                    self._register_service_rule_unlocked(
                        service=srv_doc,
                        plan=plan,
                        conf_str=p["confidence"],
                        mode="ESCALATION-L3",
                        result_id=p.get("result_id", "escalation_l3"),
                    )
                    actions_to_run.append(
                        (
                            dict(srv_doc),
                            plan,
                            p["confidence"],
                            "ESCALATION-L3",
                            p.get("result_id", "escalation_l3"),
                            "Escalation-L3",
                        )
                    )
                    notify_events.append(
                        (
                            "sync_pending",
                            {
                                "service_id": sid,
                                "note": f"🚨 Leo thang Tầng 3 ({int(elapsed)}s): Hệ thống đã tự động bảo vệ",
                            },
                        )
                    )
                else:
                    # Quy tắc an toàn bắt buộc: Unknown_Anomaly, tắt L3 auto, hoặc độ tin cậy < ngưỡng KHÔNG tự chặn
                    target_str = f"{srv_doc['service_name']} ({srv_doc['address']}:{srv_doc['port']})"
                    reason = (
                        "chế độ tự bảo vệ Tầng 3 đang tắt"
                        if not l3_auto
                        else f"độ tin cậy {conf_pct:.1f}% < {l3_min_conf:.0f}% hoặc Unknown_Anomaly"
                    )
                    action_str = (
                        f"[LEO THANG TẦNG 3 — THỦ CÔNG] Không tự chặn do {reason} "
                        "— yêu cầu quản trị viên kiểm tra!"
                    )
                    self.audit_logs.insert(
                        0,
                        {
                            "time": datetime.now().strftime("%H:%M:%S"),
                            "service_id": sid,
                            "scenario": p["fault_class"],
                            "trigger": "ESCALATION_L3_MANUAL",
                            "fault_class": p["fault_class"],
                            "confidence": p["confidence"],
                            "target": target_str,
                            "action": action_str,
                            "status": "ALERTED",
                            "actor": "Escalation-L3",
                        },
                    )
                    self.audit_logs = self.audit_logs[:200]
                    self.db.record_remediation_action(
                        result_id=p.get("result_id", "escalation_l3"),
                        service_id=sid,
                        scenario=p["fault_class"],
                        trigger_mode="ESCALATION_L3_MANUAL",
                        fault_class=p["fault_class"],
                        confidence=p["confidence"],
                        target_device=target_str,
                        action_text=action_str,
                        status="ALERTED",
                        actor="Escalation-L3",
                    )
                    notify_events.append(
                        (
                            "unknown_anomaly",
                            {
                                "service": dict(srv_doc),
                                "severity_level": sev,
                                "confidence": p["confidence"],
                                "title": plan.get("title", "Cần kiểm tra thủ công"),
                                "tier": "L3",
                            },
                        )
                    )

        # 2) Kiểm tra leo thang cảnh báo thủ công cho Unknown_Anomaly (TUYỆT ĐỐI không tự chạy iptables)
        for sid, info in list(self.alerted_services.items()):
            if info.get("fault_class") != "Unknown_Anomaly" or sid in self.pending_approvals:
                continue
            ev = service_evaluations.get(sid)
            if not ev or ev.get("severity_level") not in ("HIGH", "CRITICAL"):
                continue
            elapsed = now_ts - float(info.get("created_ts", now_ts))
            if elapsed >= self.notifier.l2_seconds and not info.get("l2_notified"):
                info["l2_notified"] = True
                notify_events.append(
                    (
                        "unknown_anomaly",
                        {
                            "service": info["service"],
                            "severity_level": ev["severity_level"],
                            "confidence": info["confidence"],
                            "title": info["title"],
                            "tier": "L2",
                        },
                    )
                )
            elif elapsed >= self.notifier.l3_seconds and not info.get("l3_notified"):
                info["l3_notified"] = True
                notify_events.append(
                    (
                        "unknown_anomaly",
                        {
                            "service": info["service"],
                            "severity_level": ev["severity_level"],
                            "confidence": info["confidence"],
                            "title": info["title"],
                            "tier": "L3",
                        },
                    )
                )

        # 3) Đánh giá sự cố mới phát sinh ở chu kỳ hiện tại
        for sid, ev in service_evaluations.items():
            srv_doc = next((s for s in self.db.services_cache if s["service_id"] == sid), ev)
            svc_policy = self.db.get_effective_service_policy(sid)
            if not svc_policy["is_active"]:
                continue

            # Tầng 0 (SUPPRESSED): TransientSpike -> CHỈ ghi log, TUYỆT ĐỐI KHÔNG gửi Telegram!
            if ev["severity_level"] == "MEDIUM" and not ev["policy_gate"]["trigger_model3"]:
                if now_ts - self.spike_log_cooldown.get(sid, 0.0) >= float(getattr(self, "spike_log_cooldown_seconds", 18.0)):
                    self.spike_log_cooldown[sid] = now_ts
                    result_id = self.db.record_ai_inference_and_incident(
                        service_id=sid,
                        scenario="TransientSpike",
                        m1_score=ev["model1"]["anomaly_score"],
                        m1_severity=ev["severity_level"],
                        m2_prob_pct=ev["model2"]["prob_5m_pct"],
                        m2_forecast_level=ev["model2"]["forecast_level"],
                        trigger_m3=False,
                        m3_prediction="Normal (Standby)",
                        m3_confidence=0.0,
                        telemetry_snapshot=ev["metrics"],
                        recommendation=ev["impact_description"],
                    )
                    entry = {
                        "time": datetime.now().strftime("%H:%M:%S"),
                        "service_id": sid,
                        "scenario": "TransientSpike",
                        "trigger": "SLIDING_WINDOW_FILTER",
                        "fault_class": "TransientSpike",
                        "confidence": f"Hiện tại: {ev['severity_label_vi']} | Dự báo 5m: {ev['model2']['forecast_label_vi']} ({ev['model2']['prob_5m_pct']}%)",
                        "target": f"{ev['service_name']} ({ev['address']}:{ev['port']})",
                        "action": "Cửa sổ trượt phát hiện dao động thoáng qua & Dự báo 5m tự hồi phục -> Chặn báo động giả!",
                        "status": "SUPPRESSED",
                        "actor": "AI-Filter",
                    }
                    self.audit_logs.insert(0, entry)
                    self.audit_logs = self.audit_logs[:200]
                    self.db.record_remediation_action(
                        result_id=result_id,
                        service_id=sid,
                        scenario="TransientSpike",
                        trigger_mode="SLIDING_WINDOW_FILTER",
                        fault_class="TransientSpike",
                        confidence=entry["confidence"],
                        target_device=entry["target"],
                        action_text=entry["action"],
                        status="SUPPRESSED",
                        actor="AI-Filter",
                    )
                continue

            if not ev["policy_gate"]["trigger_model3"]:
                continue

            if now_ts - self.dismissed_cooldown.get(sid, 0.0) < float(getattr(self, "dismissed_cooldown_seconds", 45.0)):
                continue

            fault_cls = ev["model3"]["fault_class"]
            plan = ev["model3"].get("_full_plan") or build_service_remediation_plan(fault_cls, srv_doc)
            existing_rule = self.active_service_rules.get(sid)
            plan_rb = plan.get("rollback_cmds") or ([plan["rollback_cmd"]] if plan.get("rollback_cmd") else [])
            existing_rb = (
                existing_rule.get("rollback_cmds")
                or ([existing_rule["rollback_cmd"]] if existing_rule.get("rollback_cmd") else [])
            ) if existing_rule else []
            if existing_rule and plan_rb and all(cmd in existing_rb for cmd in plan_rb):
                continue
            if (
                sid in self.pending_approvals
                and self.pending_approvals[sid].get("fault_class") == fault_cls
                and self.pending_approvals[sid].get("remediation", {}).get("attacker_ip") == plan.get("attacker_ip")
            ):
                continue
            if now_ts - self.incident_cooldown.get(sid, 0.0) < float(getattr(self, "incident_cooldown_seconds", 12.0)):
                continue

            self.incident_cooldown[sid] = now_ts
            conf_pct = float(ev["model3"]["confidence_pct"])
            conf_str = f"{conf_pct:.1f}%"

            result_id = self.db.record_ai_inference_and_incident(
                service_id=sid,
                scenario=fault_cls,
                m1_score=ev["model1"]["anomaly_score"],
                m1_severity=ev["severity_level"],
                m2_prob_pct=ev["model2"]["prob_5m_pct"],
                m2_forecast_level=ev["model2"]["forecast_level"],
                trigger_m3=True,
                m3_prediction=fault_cls,
                m3_confidence=conf_pct,
                telemetry_snapshot=ev["metrics"],
                recommendation=plan["title"],
            )

            self.alerted_services[sid] = {
                "service": dict(srv_doc),
                "fault_class": fault_cls,
                "severity_level": ev["severity_level"],
                "confidence": conf_str,
                "title": plan["title"],
                "created_ts": now_ts,
                "l2_notified": False,
                "l3_notified": False,
                "normal_streak": 0,
            }

            eff_mode = svc_policy["effective_response_mode"]
            if fault_cls == "Unknown_Anomaly" or not plan.get("apply_cmds"):
                entry = {
                    "time": datetime.now().strftime("%H:%M:%S"),
                    "service_id": sid,
                    "scenario": fault_cls,
                    "trigger": "ALERT_ONLY",
                    "fault_class": fault_cls,
                    "confidence": conf_str,
                    "target": f"{srv_doc['service_name']} ({srv_doc['address']}:{srv_doc['port']})",
                    "action": plan["title"],
                    "status": "ALERTED",
                    "actor": "AI-RCA",
                }
                self.audit_logs.insert(0, entry)
                self.audit_logs = self.audit_logs[:200]
                self.db.record_remediation_action(
                    result_id=result_id,
                    service_id=sid,
                    scenario=fault_cls,
                    trigger_mode="ALERT_ONLY",
                    fault_class=fault_cls,
                    confidence=conf_str,
                    target_device=entry["target"],
                    action_text=entry["action"],
                    status="ALERTED",
                    actor="AI-RCA",
                )
                notify_events.append(
                    (
                        "unknown_anomaly",
                        {
                            "service": dict(srv_doc),
                            "severity_level": ev["severity_level"],
                            "confidence": conf_str,
                            "title": plan["title"],
                            "tier": "L1",
                        },
                    )
                )
            elif eff_mode == "AUTO_PILOT":
                self._register_service_rule_unlocked(
                    service=srv_doc,
                    plan=plan,
                    conf_str=conf_str,
                    mode="AUTO-PILOT",
                    result_id=result_id,
                )
                actions_to_run.append(
                    (dict(srv_doc), plan, conf_str, "AUTO-PILOT", result_id, "AUTO-PILOT")
                )
            else:
                pending_item = {
                    "result_id": result_id,
                    "service_id": sid,
                    "service_name": srv_doc["service_name"],
                    "address": srv_doc["address"],
                    "port": srv_doc["port"],
                    "fault_class": fault_cls,
                    "confidence": conf_str,
                    "confidence_pct": conf_pct,
                    "severity_level": ev["severity_level"],
                    "created_ts": now_ts,
                    "created_at": datetime.now().strftime("%H:%M:%S"),
                    "escalation_tier": "L1",
                    "l2_notified": False,
                    "l3_handled": False,
                    "normal_streak": 0,
                    "remediation": plan,
                }
                self.pending_approvals[sid] = pending_item
                entry = {
                    "time": datetime.now().strftime("%H:%M:%S"),
                    "service_id": sid,
                    "scenario": fault_cls,
                    "trigger": "MANUAL_WAIT",
                    "fault_class": fault_cls,
                    "confidence": conf_str,
                    "target": f"{srv_doc['service_name']} ({srv_doc['address']}:{srv_doc['port']})",
                    "action": f"[CHỜ PHÊ DUYỆT · L1] {plan['title']}",
                    "status": "PENDING",
                    "actor": "Escalation-L1",
                }
                self.audit_logs.insert(0, entry)
                self.audit_logs = self.audit_logs[:200]
                self.db.record_remediation_action(
                    result_id=result_id,
                    service_id=sid,
                    scenario=fault_cls,
                    trigger_mode="MANUAL_WAIT",
                    fault_class=fault_cls,
                    confidence=conf_str,
                    target_device=entry["target"],
                    action_text=entry["action"],
                    status="PENDING",
                    actor="Escalation-L1",
                )
                notify_events.append(("pending_l1", {"item": dict(pending_item)}))

        # 4) Theo dõi Auto-Resolved: khi dịch vụ từng cảnh báo quay về NORMAL ổn định >= N chu kỳ liên tiếp
        resolved_need = int(getattr(self, "auto_resolved_cycles", 2))
        for sid, info in list(self.alerted_services.items()):
            ev = service_evaluations.get(sid)
            if ev and ev.get("severity_level") == "NORMAL" and sid not in self.pending_approvals:
                info["normal_streak"] = int(info.get("normal_streak", 0)) + 1
                if info["normal_streak"] >= resolved_need:
                    self.alerted_services.pop(sid, None)
                    notify_events.append(
                        (
                            "auto_resolved",
                            {
                                "service": info["service"],
                                "prev_fault": info["fault_class"],
                                "metrics": dict(ev["metrics"]),
                                "resolved_cycles": resolved_need,
                            },
                        )
                    )
            else:
                info["normal_streak"] = 0

        return actions_to_run, notify_events

    def _compute_evaluations_no_lock(
        self,
        services_list: List[Dict[str, Any]],
        sample: Tuple[bool, Dict[str, float], Dict[str, Dict[str, float]]],
        lab_up: bool,
        dp_ready: bool,
    ) -> Dict[str, Dict[str, Any]]:
        """Tính Cửa sổ trượt + Batch Model 1 EIF + Model 2 RCA NGOÀI self._lock để HTTP không bị trễ."""
        _, _, sla_map = sample
        default_offline_kpis = {
            "latency": 2.0,
            "jitter": 0.5,
            "packet_loss": 0.0,
            "throughput": 0.0,
            "response_time": 5.0,
            "uptime": 100.0,
        }
        feat_rows: List[Tuple[Dict[str, Any], Dict[str, float]]] = []
        for srv in services_list:
            sid = srv["service_id"]
            inst_kpis = sla_map.get(sid, default_offline_kpis)
            feat_row = self._build_sliding_window_row_for_service(sid, inst_kpis)
            feat_rows.append((srv, feat_row))

        # Gọi EIF 1 LẦN DUY NHẤT theo batch (nhanh gấp 4x so với gọi lẻ từng dịch vụ!)
        m1_cols: List[str] = self.m1_bundle["feature_names"]
        if feat_rows:
            x_m1_batch = np.array([[float(fr.get(c, 0.0)) for c in m1_cols] for _, fr in feat_rows])
            x_m1_batch_s = np.arcsinh(self.m1_bundle["scaler"].transform(x_m1_batch))
            eif_scores = self.m1_model.anomaly_score(x_m1_batch_s)
        else:
            eif_scores = []

        service_evaluations: Dict[str, Dict[str, Any]] = {}
        for idx, (srv, feat_row) in enumerate(feat_rows):
            ev = self._evaluate_single_service(srv, feat_row, precomputed_eif_score=float(eif_scores[idx]))
            service_evaluations[srv["service_id"]] = ev
        return service_evaluations

    def _commit_step_unlocked(
        self,
        services_snapshot: List[Dict[str, Any]],
        sample: Tuple[bool, Dict[str, float], Dict[str, Dict[str, float]]],
        service_evaluations: Dict[str, Dict[str, Any]],
        custom_time: str | None = None,
        allow_remediation: bool = True,
    ) -> Tuple[
        Dict[str, Any],
        List[Tuple[Dict[str, Any], Dict[str, Any], str, str, str, str]],
        List[Tuple[str, Dict[str, Any]]],
    ]:
        self.tick_counter += 1
        now_t = custom_time or datetime.now().strftime("%H:%M:%S")
        _, host_tele, _ = sample

        actions_to_run: List[Tuple[Dict[str, Any], Dict[str, Any], str, str, str, str]] = []
        notify_events: List[Tuple[str, Dict[str, Any]]] = []
        if allow_remediation and custom_time is None and self.lab_running and self.dataplane_ready:
            actions_to_run, notify_events = self._process_realtime_policy_actions_unlocked(service_evaluations)

        services_perf: Dict[str, Dict[str, float]] = {}
        for sid, ev in service_evaluations.items():
            active_rule = self.active_service_rules.get(sid)
            pending_rule = self.pending_approvals.get(sid)
            svc_pol = self.db.get_effective_service_policy(sid)
            ev["active_rule"] = active_rule
            ev["pending_rule"] = pending_rule
            ev["protection_status"] = (
                "PROTECTED" if active_rule else ("PENDING_APPROVAL" if pending_rule else "MONITORING")
            )
            ev["alert_rule"] = {
                "has_custom_rule": bool(svc_pol["has_custom_rule"]),
                "is_active": bool(svc_pol["is_active"]),
                "response_mode": svc_pol["response_mode"],
                "effective_response_mode": svc_pol["effective_response_mode"],
            }
            ev["policy_gate"]["auto_pilot"] = svc_pol["effective_response_mode"] == "AUTO_PILOT"
            ev["policy_gate"]["response_mode"] = svc_pol["effective_response_mode"]
            ev["policy_gate"]["rule_active"] = bool(svc_pol["is_active"])
            services_perf[sid] = ev["metrics"]

        self.db.update_services_live_state(service_evaluations)

        sev_order = {"NORMAL": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
        primary_ev = max(
            service_evaluations.values(),
            key=lambda e: (sev_order.get(e["severity_level"], 0), e["model1"]["anomaly_score"]),
        ) if service_evaluations else None

        point = {
            "time": now_t,
            "eif_score": primary_ev["model1"]["anomaly_score"] if primary_ev else 0.38,
            "prob_5m_pct": primary_ev["model2"]["prob_5m_pct"] if primary_ev else 1.0,
            "services": services_perf,
        }
        self.performance_history.append(point)
        if len(self.performance_history) > 16:
            self.performance_history = self.performance_history[-16:]

        blocked_targets = [
            f"{r['attacker_ip']} -> {r['service_name']} ({r['address']}:{r['port']})"
            for r in self.active_service_rules.values()
        ]
        first_pending = next(iter(self.pending_approvals.values()), None)

        state = {
            "timestamp": now_t,
            "lab_running": self.lab_running,
            "dataplane_ready": self.dataplane_ready,
            "performance_history": list(self.performance_history),
            "service_evaluations": service_evaluations,
            "model1": primary_ev["model1"] if primary_ev else {},
            "model2": primary_ev["model2"] if primary_ev else {},
            "policy_gate": (
                {**primary_ev["policy_gate"], "auto_pilot": self.auto_pilot}
                if primary_ev
                else {"auto_pilot": self.auto_pilot}
            ),
            "model3": primary_ev["model3"] if primary_ev else {},
            "telemetry": {
                "active_services_count": len(services_snapshot),
                "protected_services_count": len(self.active_service_rules),
                "pending_approvals_count": len(self.pending_approvals),
                "fw_rx_pkts_rate": round(float(host_tele.get("fw_rx_pkts", 0.0)), 1),
                "fw_out_pkts_rate": round(float(host_tele.get("fw_out_pkts", 0.0)), 1),
                "srv_rx_pkts_rate": round(float(host_tele.get("srv_rx_pkts", 0.0)), 1),
                "srv_tcp_rst_rate": round(float(host_tele.get("tcp_rst_rate", 0.0)), 1),
                "srv_cpu_usage": round(float(host_tele.get("srv_cpu", 0.0)), 1),
                "nginx_req_rate": round(float(host_tele.get("nginx_rps", 0.0)), 1),
                "api_req_rate": round(float(host_tele.get("api_rps", 0.0)), 1),
                "api_latency_ms": round(float(host_tele.get("api_lat_s", 0.0)) * 1000.0, 1),
            },
            "network_state": {
                "blocked_ips": blocked_targets,
                "active_service_rules": list(self.active_service_rules.values()),
                "pending_approvals": list(self.pending_approvals.values()),
                "pending_approval": first_pending,
            },
            "db_stats": self.db.get_collection_stats(),
            "telegram": self.notifier.get_status(),
            "settings": self.db.get_public_settings(),
            "audit_logs": self.audit_logs[:100],
        }
        return state, actions_to_run, notify_events

    def _patch_latest_state_unlocked(self) -> Dict[str, Any]:
        """Cập nhật tức thì (< 0.5ms) trạng thái hiển thị sau các thao tác bấm nút mà không gọi docker exec."""
        if not self.latest_state:
            return self.latest_state
        st = dict(self.latest_state)
        st["audit_logs"] = self.audit_logs[:100]
        st["db_stats"] = self.db.get_collection_stats()
        st["telegram"] = self.notifier.get_status()
        st["settings"] = self.db.get_public_settings()
        if isinstance(st.get("policy_gate"), dict):
            pg = dict(st["policy_gate"])
            pg["auto_pilot"] = self.auto_pilot
            st["policy_gate"] = pg
        evals = dict(st.get("service_evaluations") or {})
        valid_ids = {s["service_id"] for s in self.db.services_cache}
        for sid in list(evals.keys()):
            if sid not in valid_ids:
                evals.pop(sid, None)
        for sid, ev in evals.items():
            ev_c = dict(ev)
            active_rule = self.active_service_rules.get(sid)
            pending_rule = self.pending_approvals.get(sid)
            svc_pol = self.db.get_effective_service_policy(sid)
            ev_c["active_rule"] = active_rule
            ev_c["pending_rule"] = pending_rule
            ev_c["protection_status"] = (
                "PROTECTED" if active_rule else ("PENDING_APPROVAL" if pending_rule else "MONITORING")
            )
            ev_c["alert_rule"] = {
                "has_custom_rule": bool(svc_pol["has_custom_rule"]),
                "is_active": bool(svc_pol["is_active"]),
                "response_mode": svc_pol["response_mode"],
                "effective_response_mode": svc_pol["effective_response_mode"],
            }
            if isinstance(ev_c.get("policy_gate"), dict):
                ev_c["policy_gate"] = {
                    **ev_c["policy_gate"],
                    "auto_pilot": svc_pol["effective_response_mode"] == "AUTO_PILOT",
                    "response_mode": svc_pol["effective_response_mode"],
                    "rule_active": bool(svc_pol["is_active"]),
                    "rule_source": "SERVICE_CUSTOM" if svc_pol["has_custom_rule"] else "GLOBAL_DEFAULT",
                }
            evals[sid] = ev_c
        st["service_evaluations"] = evals
        blocked_targets = [
            f"{r['attacker_ip']} -> {r['service_name']} ({r['address']}:{r['port']})"
            for r in self.active_service_rules.values()
        ]
        st["network_state"] = {
            "blocked_ips": blocked_targets,
            "active_service_rules": list(self.active_service_rules.values()),
            "pending_approvals": list(self.pending_approvals.values()),
            "pending_approval": next(iter(self.pending_approvals.values()), None),
        }
        self.latest_state = st
        return st

    def _step_all_services_unlocked(
        self,
        custom_time: str | None = None,
        prefetched_sample: Tuple[bool, Dict[str, float], Dict[str, Dict[str, float]]] | None = None,
        allow_remediation: bool = True,
    ) -> Dict[str, Any]:
        services_list = [dict(s) for s in self.db.services_cache]
        sample = prefetched_sample if prefetched_sample is not None else (False, {}, {})
        evals = self._compute_evaluations_no_lock(services_list, sample, self.lab_running, self.dataplane_ready)
        state, _, _ = self._commit_step_unlocked(
            services_snapshot=services_list,
            sample=sample,
            service_evaluations=evals,
            custom_time=custom_time,
            allow_remediation=allow_remediation,
        )
        return state

    def get_latest_state(self) -> Dict[str, Any]:
        with self._lock:
            return self.latest_state

    def _register_service_rule_unlocked(
        self,
        service: Dict[str, Any],
        plan: Dict[str, Any],
        conf_str: str,
        mode: str,
        result_id: str = "manual",
    ) -> None:
        sid = service["service_id"]
        self.pending_approvals.pop(sid, None)
        now_str = datetime.now().strftime("%H:%M:%S")

        def _split_cmds(cmd_str: str) -> List[str]:
            return [c.strip() for c in str(cmd_str or "").split("&&") if c.strip()]

        new_cmds = _split_cmds(plan.get("command", ""))
        new_rb = [
            list(c)
            for c in (plan.get("rollback_cmds") or ([plan["rollback_cmd"]] if plan.get("rollback_cmd") else []))
            if c
        ]
        new_ips = [ip.strip() for ip in str(plan.get("attacker_ip", "")).split(",") if ip.strip()]
        new_entry = {
            "fault_class": plan["fault_class"],
            "attacker_ip": ", ".join(new_ips) or str(plan.get("attacker_ip", "203.0.113.10")),
            "target_node": plan.get("target_node", ""),
            "commands": list(new_cmds),
            "command": " && ".join(new_cmds) if new_cmds else str(plan.get("command", "")),
            "rollback_cmds": list(new_rb),
            "applied_at": now_str,
            "mode": mode,
        }

        prev = self.active_service_rules.get(sid)
        if prev:
            # Luôn cộng dồn (merge) mọi luật bảo vệ của dịch vụ, kể cả khi nhiều loại tấn công khác nhau xảy ra liên tiếp
            merged_ips: List[str] = []
            for s in (prev.get("attacker_ip", ""), plan.get("attacker_ip", "")):
                for ip in str(s).split(","):
                    ip = ip.strip()
                    if ip and ip not in merged_ips:
                        merged_ips.append(ip)

            merged_faults: List[str] = []
            prev_faults = list(prev.get("fault_classes") or [])
            if not prev_faults:
                prev_faults = [f.strip() for f in str(prev.get("fault_class", "")).split(",") if f.strip()]
            for fc in prev_faults + [plan["fault_class"]]:
                fc_s = str(fc).strip()
                if fc_s and fc_s not in merged_faults:
                    merged_faults.append(fc_s)

            merged_nodes: List[str] = []
            prev_nodes = list(prev.get("target_nodes") or ([prev.get("target_node", "")] if prev.get("target_node") else []))
            for nd in prev_nodes + [plan.get("target_node", "")]:
                nd_s = str(nd).strip()
                if nd_s and nd_s not in merged_nodes:
                    merged_nodes.append(nd_s)

            merged_cmds: List[str] = []
            prev_cmds = list(prev.get("commands") or _split_cmds(prev.get("command", "")))
            for c in prev_cmds + new_cmds:
                if c and c not in merged_cmds:
                    merged_cmds.append(c)

            merged_rb: List[List[str]] = [
                list(c)
                for c in (prev.get("rollback_cmds") or ([prev["rollback_cmd"]] if prev.get("rollback_cmd") else []))
                if c
            ]
            for c in new_rb:
                if c not in merged_rb:
                    merged_rb.append(c)

            prev_items = prev.get("rules")
            if isinstance(prev_items, list) and prev_items:
                merged_items: List[Dict[str, Any]] = [
                    {
                        **it,
                        "commands": list(it.get("commands") or _split_cmds(it.get("command", ""))),
                        "rollback_cmds": [list(c) for c in (it.get("rollback_cmds") or []) if c],
                    }
                    for it in prev_items
                ]
            else:
                merged_items = [
                    {
                        "fault_class": prev.get("fault_class", ""),
                        "attacker_ip": prev.get("attacker_ip", ""),
                        "target_node": prev.get("target_node", ""),
                        "commands": list(prev_cmds),
                        "command": " && ".join(prev_cmds),
                        "rollback_cmds": list(merged_rb),
                        "applied_at": prev.get("applied_at", now_str),
                        "mode": prev.get("mode", mode),
                    }
                ]

            existing_item = next(
                (it for it in merged_items if it.get("fault_class") == plan["fault_class"]),
                None,
            )
            if existing_item:
                it_ips = [ip.strip() for ip in str(existing_item.get("attacker_ip", "")).split(",") if ip.strip()]
                for ip in new_ips:
                    if ip not in it_ips:
                        it_ips.append(ip)
                it_cmds = list(existing_item.get("commands") or [])
                for c in new_cmds:
                    if c not in it_cmds:
                        it_cmds.append(c)
                it_rb = [list(c) for c in (existing_item.get("rollback_cmds") or []) if c]
                for c in new_rb:
                    if c not in it_rb:
                        it_rb.append(c)
                existing_item["attacker_ip"] = ", ".join(it_ips)
                existing_item["commands"] = it_cmds
                existing_item["command"] = " && ".join(it_cmds)
                existing_item["rollback_cmds"] = it_rb
                existing_item["applied_at"] = now_str
                existing_item["mode"] = mode
            else:
                merged_items.append(new_entry)

            rule_record = dict(prev)
            rule_record["fault_class"] = ", ".join(merged_faults)
            rule_record["fault_classes"] = merged_faults
            rule_record["attacker_ip"] = ", ".join(merged_ips)
            rule_record["target_node"] = " + ".join(merged_nodes)
            rule_record["target_nodes"] = merged_nodes
            rule_record["commands"] = merged_cmds
            rule_record["command"] = " && ".join(merged_cmds)
            rule_record["rollback_cmd"] = merged_rb[0] if merged_rb else []
            rule_record["rollback_cmds"] = merged_rb
            rule_record["rules"] = merged_items
            rule_record["applied_at"] = now_str
            rule_record["mode"] = mode
        else:
            rule_record = {
                "service_id": sid,
                "service_name": service["service_name"],
                "address": service["address"],
                "port": service["port"],
                "fault_class": plan["fault_class"],
                "fault_classes": [plan["fault_class"]],
                "attacker_ip": new_entry["attacker_ip"],
                "target_node": plan["target_node"],
                "target_nodes": [plan["target_node"]],
                "commands": new_cmds,
                "command": new_entry["command"],
                "rollback_cmd": new_rb[0] if new_rb else [],
                "rollback_cmds": new_rb,
                "rules": [new_entry],
                "applied_at": now_str,
                "mode": mode,
            }
        self.active_service_rules[sid] = rule_record

    def _dispatch_notify_events(self, events: List[Tuple[str, Dict[str, Any]]]) -> None:
        """Đẩy danh sách thông báo sang Telegram notifier NGOÀI `self._lock` (không bao giờ chặn HTTP)."""
        for kind, payload in events:
            try:
                if kind == "pending_l1":
                    self.notifier.notify_pending_l1(payload["item"])
                elif kind == "escalation_l2":
                    self.notifier.notify_escalation_l2(payload["item"], int(payload.get("elapsed_s", 0)))
                elif kind == "unknown_anomaly":
                    self.notifier.notify_unknown_anomaly(
                        service=payload["service"],
                        severity_level=payload["severity_level"],
                        confidence=payload["confidence"],
                        title=payload["title"],
                        tier=payload.get("tier", "L1"),
                    )
                elif kind == "auto_resolved":
                    self.notifier.notify_auto_resolved(
                        service=payload["service"],
                        prev_fault=payload["prev_fault"],
                        metrics=payload["metrics"],
                        resolved_cycles=int(payload.get("resolved_cycles", 2)),
                    )
                elif kind == "sync_pending":
                    self.notifier.sync_pending_resolved(payload["service_id"], payload["note"])
            except Exception:
                pass

    def _run_remediation_async(
        self,
        service: Dict[str, Any],
        plan: Dict[str, Any],
        conf_str: str,
        mode: str,
        result_id: str = "manual",
        actor: str = "AUTO-PILOT",
    ) -> None:
        def _worker() -> None:
            sid = service["service_id"]
            _, exec_status = execute_service_remediation(plan)
            target_str = f"{service['service_name']} ({service['address']}:{service['port']})"
            action_str = f"[{exec_status}] {plan['title']} | CMD: {plan['command']}"
            with self._lock:
                self.audit_logs.insert(
                    0,
                    {
                        "time": datetime.now().strftime("%H:%M:%S"),
                        "service_id": sid,
                        "scenario": plan["fault_class"],
                        "trigger": mode,
                        "fault_class": plan["fault_class"],
                        "confidence": conf_str,
                        "target": target_str,
                        "action": action_str,
                        "status": "REMEDIATED",
                        "actor": actor,
                    },
                )
                self.audit_logs = self.audit_logs[:200]
                self.db.record_remediation_action(
                    result_id=result_id,
                    service_id=sid,
                    scenario=plan["fault_class"],
                    trigger_mode=mode,
                    fault_class=plan["fault_class"],
                    confidence=conf_str,
                    target_device=target_str,
                    action_text=action_str,
                    status="REMEDIATED",
                    actor=actor,
                )
                self._patch_latest_state_unlocked()

            # Gửi báo cáo đã chặn kèm nút Rollback sang Telegram NGOÀI lock
            self.notifier.notify_remediated(
                service=service,
                plan=plan,
                conf_str=conf_str,
                mode=mode,
                actor=actor,
                exec_status=exec_status,
            )

        threading.Thread(target=_worker, daemon=True).start()

    def approve_pending(self, service_id: str | None = None, actor: str = "admin (Web)") -> Dict[str, Any]:
        to_run: List[Tuple[Dict[str, Any], Dict[str, Any], str, str, str]] = []
        with self._lock:
            target_ids = (
                [service_id]
                if (service_id and service_id in self.pending_approvals)
                else ([] if service_id else list(self.pending_approvals.keys()))
            )
            for sid in target_ids:
                p = self.pending_approvals.get(sid)
                if not p:
                    continue
                srv_doc = next((s for s in self.db.services_cache if s["service_id"] == sid), p)
                self._register_service_rule_unlocked(
                    service=srv_doc,
                    plan=p["remediation"],
                    conf_str=p["confidence"],
                    mode="HUMAN-APPROVED",
                    result_id=p.get("result_id", "manual"),
                )
                to_run.append((dict(srv_doc), p["remediation"], p["confidence"], "HUMAN-APPROVED", p.get("result_id", "manual")))
            st = self._patch_latest_state_unlocked()

        now_str = datetime.now().strftime("%H:%M:%S")
        for srv_doc, plan, conf_str, mode, result_id in to_run:
            self.notifier.sync_pending_resolved(
                srv_doc["service_id"],
                f"✅ Đã phê duyệt bởi {actor} lúc {now_str}",
            )
            self._run_remediation_async(srv_doc, plan, conf_str, mode, result_id, actor=actor)
        return st

    def dismiss_pending(self, service_id: str | None = None, actor: str = "admin (Web)") -> Dict[str, Any]:
        dismissed_ids: List[str] = []
        with self._lock:
            target_ids = (
                [service_id]
                if (service_id and service_id in self.pending_approvals)
                else ([] if service_id else list(self.pending_approvals.keys()))
            )
            now_ts = time.time()
            for sid in target_ids:
                p = self.pending_approvals.pop(sid, None)
                if not p:
                    continue
                dismissed_ids.append(sid)
                self.dismissed_cooldown[sid] = now_ts
                target_str = f"{p['service_name']} ({p['address']}:{p['port']})"
                cd_sec = int(getattr(self, "dismissed_cooldown_seconds", 45))
                action_str = f"[ĐÃ BỎ QUA] Quản trị viên bỏ qua đề xuất chặn cho {p['fault_class']} (tạm tắt {cd_sec}s)"
                self.audit_logs.insert(
                    0,
                    {
                        "time": datetime.now().strftime("%H:%M:%S"),
                        "service_id": sid,
                        "scenario": p["fault_class"],
                        "trigger": "HUMAN_DISMISS",
                        "fault_class": p["fault_class"],
                        "confidence": p["confidence"],
                        "target": target_str,
                        "action": action_str,
                        "status": "DISMISSED",
                        "actor": actor,
                    },
                )
                self.audit_logs = self.audit_logs[:200]
                self.db.record_remediation_action(
                    result_id=p.get("result_id", "dismiss"),
                    service_id=sid,
                    scenario=p["fault_class"],
                    trigger_mode="HUMAN_DISMISS",
                    fault_class=p["fault_class"],
                    confidence=p["confidence"],
                    target_device=target_str,
                    action_text=action_str,
                    status="DISMISSED",
                    actor=actor,
                )
            st = self._patch_latest_state_unlocked()

        now_str = datetime.now().strftime("%H:%M:%S")
        for sid in dismissed_ids:
            self.notifier.sync_pending_resolved(sid, f"❌ Đã bỏ qua bởi {actor} lúc {now_str}")
        return st

    def rollback_service_or_all(
        self,
        service_id: str | None = None,
        fault_class: str | None = None,
        actor: str = "admin (Web)",
    ) -> Dict[str, Any]:
        with self._lock:
            if service_id:
                if service_id not in self.active_service_rules:
                    return self._patch_latest_state_unlocked()

                cur_rule = self.active_service_rules[service_id]
                target_str = f"{cur_rule['service_name']} ({cur_rule['address']}:{cur_rule['port']})"
                fc_target = str(fault_class or "").strip()
                cur_items = cur_rule.get("rules") if isinstance(cur_rule.get("rules"), list) else []

                if fc_target and cur_items:
                    matched_items = [it for it in cur_items if str(it.get("fault_class", "")).strip() == fc_target]
                    kept_items = [it for it in cur_items if str(it.get("fault_class", "")).strip() != fc_target]
                    if not matched_items:
                        return self._patch_latest_state_unlocked()

                    if kept_items:
                        removed_rb: List[List[str]] = []
                        for it in matched_items:
                            for c in (it.get("rollback_cmds") or []):
                                if c and c not in removed_rb:
                                    removed_rb.append(list(c))

                        # Xây lại bản ghi luật còn lại của dịch vụ từ kept_items
                        kept_faults: List[str] = []
                        kept_ips: List[str] = []
                        kept_nodes: List[str] = []
                        kept_cmds: List[str] = []
                        kept_rb: List[List[str]] = []
                        for it in kept_items:
                            fc_s = str(it.get("fault_class", "")).strip()
                            if fc_s and fc_s not in kept_faults:
                                kept_faults.append(fc_s)
                            for ip in str(it.get("attacker_ip", "")).split(","):
                                ip = ip.strip()
                                if ip and ip not in kept_ips:
                                    kept_ips.append(ip)
                            nd_s = str(it.get("target_node", "")).strip()
                            if nd_s and nd_s not in kept_nodes:
                                kept_nodes.append(nd_s)
                            for c in (it.get("commands") or []):
                                if c and c not in kept_cmds:
                                    kept_cmds.append(c)
                            for c in (it.get("rollback_cmds") or []):
                                if c and c not in kept_rb:
                                    kept_rb.append(list(c))

                        updated_rule = dict(cur_rule)
                        updated_rule["fault_class"] = ", ".join(kept_faults)
                        updated_rule["fault_classes"] = kept_faults
                        updated_rule["attacker_ip"] = ", ".join(kept_ips)
                        updated_rule["target_node"] = " + ".join(kept_nodes)
                        updated_rule["target_nodes"] = kept_nodes
                        updated_rule["commands"] = kept_cmds
                        updated_rule["command"] = " && ".join(kept_cmds)
                        updated_rule["rollback_cmd"] = kept_rb[0] if kept_rb else []
                        updated_rule["rollback_cmds"] = kept_rb
                        updated_rule["rules"] = [dict(it) for it in kept_items]
                        updated_rule["applied_at"] = kept_items[-1].get("applied_at", cur_rule.get("applied_at", ""))
                        updated_rule["mode"] = kept_items[-1].get("mode", cur_rule.get("mode", "AUTO-PILOT"))
                        self.active_service_rules[service_id] = updated_rule
                        self.incident_cooldown.pop(service_id, None)

                        remaining = list(self.active_service_rules.values())
                        removed_plan = {"rollback_cmds": removed_rb}
                        action_str = (
                            f"[ROLLED_BACK (LIVE OOB)] Đã gỡ riêng luật chặn {fc_target} của dịch vụ {target_str} "
                            f"bằng iptables -D (còn lại {len(kept_items)} loại luật đang hoạt động)"
                        )
                        self.audit_logs.insert(
                            0,
                            {
                                "time": datetime.now().strftime("%H:%M:%S"),
                                "service_id": service_id,
                                "scenario": "RuleRollback",
                                "trigger": "RULE_RESET",
                                "fault_class": fc_target,
                                "confidence": "100%",
                                "target": target_str,
                                "action": action_str,
                                "status": "ROLLED_BACK",
                                "actor": actor,
                            },
                        )
                        self.audit_logs = self.audit_logs[:200]
                        self.db.record_remediation_action(
                            result_id="rollback_rule",
                            service_id=service_id,
                            scenario="RuleRollback",
                            trigger_mode="RULE_RESET",
                            fault_class=fc_target,
                            confidence="100%",
                            target_device=target_str,
                            action_text=action_str,
                            status="ROLLED_BACK",
                            actor=actor,
                        )
                        st = self._patch_latest_state_unlocked()

                        def _rb_partial() -> None:
                            execute_service_rollback(removed_plan, remaining_rules=remaining)

                        threading.Thread(target=_rb_partial, daemon=True).start()
                        return st

                # Gỡ toàn bộ luật của dịch vụ này (không có fault_class hoặc là loại luật cuối cùng)
                rule = self.active_service_rules.pop(service_id)
                self.incident_cooldown.pop(service_id, None)
                remaining = list(self.active_service_rules.values())
                stop_attacks = not self.active_service_rules
                rb_cnt = len(rule.get("rollback_cmds") or []) or 1
                action_str = (
                    f"[ROLLED_BACK (LIVE OOB)] Đã gỡ {rb_cnt} luật bảo vệ riêng của dịch vụ {target_str} bằng iptables -D "
                    f"(không ảnh hưởng các dịch vụ khác)"
                )
                self.audit_logs.insert(
                    0,
                    {
                        "time": datetime.now().strftime("%H:%M:%S"),
                        "service_id": service_id,
                        "scenario": "ServiceRollback",
                        "trigger": "SERVICE_RESET",
                        "fault_class": fc_target or rule["fault_class"],
                        "confidence": "100%",
                        "target": target_str,
                        "action": action_str,
                        "status": "ROLLED_BACK",
                        "actor": actor,
                    },
                )
                self.audit_logs = self.audit_logs[:200]
                self.db.record_remediation_action(
                    result_id="rollback_srv",
                    service_id=service_id,
                    scenario="ServiceRollback",
                    trigger_mode="SERVICE_RESET",
                    fault_class=fc_target or rule["fault_class"],
                    confidence="100%",
                    target_device=target_str,
                    action_text=action_str,
                    status="ROLLED_BACK",
                    actor=actor,
                )
                st = self._patch_latest_state_unlocked()

                def _rb_one() -> None:
                    execute_service_rollback(rule, remaining_rules=remaining)
                    if stop_attacks:
                        stop_active_attack_processes()

                threading.Thread(target=_rb_one, daemon=True).start()
                self.notifier.sync_rule_rolled_back(service_id, actor)
                return st
            else:
                old_rules = list(self.active_service_rules.values())
                services_snap = [dict(s) for s in self.db.services_cache]
                pending_ids = list(self.pending_approvals.keys())
                self.active_service_rules.clear()
                self.pending_approvals.clear()
                self.incident_cooldown.clear()
                self.dismissed_cooldown.clear()
                action_str = "[ROLLED_BACK (LIVE OOB)] Đã gỡ bỏ toàn bộ các luật chặn iptables tạm thời cho tất cả dịch vụ"
                self.audit_logs.insert(
                    0,
                    {
                        "time": datetime.now().strftime("%H:%M:%S"),
                        "service_id": "ALL_SERVICES",
                        "scenario": "RollbackAll",
                        "trigger": "ADMIN_RESET",
                        "fault_class": "Normal",
                        "confidence": "100%",
                        "target": "All Services & Firewalls",
                        "action": action_str,
                        "status": "ROLLED_BACK",
                        "actor": actor,
                    },
                )
                self.audit_logs = self.audit_logs[:200]
                self.db.record_remediation_action(
                    result_id="rollback_all",
                    service_id="ALL_SERVICES",
                    scenario="RollbackAll",
                    trigger_mode="ADMIN_RESET",
                    fault_class="Normal",
                    confidence="100%",
                    target_device="All Services & Firewalls",
                    action_text=action_str,
                    status="ROLLED_BACK",
                    actor=actor,
                )
                st = self._patch_latest_state_unlocked()

                def _rb_all() -> None:
                    execute_oob_rollback(old_rules, services=services_snap)
                    self.collector.reset_accounting_cache()

                threading.Thread(target=_rb_all, daemon=True).start()
                now_str = datetime.now().strftime("%H:%M:%S")
                for pid in pending_ids:
                    self.notifier.sync_pending_resolved(pid, f"↩️ Đã đặt lại toàn bộ bởi {actor} lúc {now_str}")
                self.notifier.sync_rule_rolled_back(None, actor)
                return st

    def process_alertmanager_webhook(self, body: Dict[str, Any]) -> int:
        """
        Xử lý webhook cảnh báo hạ tầng cứng từ Prometheus/Alertmanager (`POST /alerts`):
        - Parse danh sách alerts (`firing` / `resolved`), lưu vào `audit_logs` + MongoDB `Alerts`.
        - Đẩy tiếp sang Telegram (CHỈ thông báo, tuyệt đối không tự chạy `iptables` từ luật tĩnh).
        """
        raw_alerts = body.get("alerts")
        if not isinstance(raw_alerts, list) or not raw_alerts:
            if isinstance(body, dict) and (body.get("labels") or body.get("alertname")):
                raw_alerts = [body]
            else:
                raw_alerts = []

        parsed_list: List[Dict[str, str]] = []
        now_time = datetime.now().strftime("%H:%M:%S")

        with self._lock:
            self.alertmanager_webhooks.insert(0, {"time": now_time, "payload": body})
            self.alertmanager_webhooks = self.alertmanager_webhooks[:30]

            for item in raw_alerts:
                if not isinstance(item, dict):
                    continue
                labels = item.get("labels") if isinstance(item.get("labels"), dict) else {}
                ann = item.get("annotations") if isinstance(item.get("annotations"), dict) else {}
                status = str(item.get("status") or body.get("status") or "firing").lower()
                alertname = str(labels.get("alertname") or item.get("alertname") or "InfrastructureAlert")
                instance = str(labels.get("instance") or labels.get("job") or "infrastructure")
                severity = str(labels.get("severity") or "warning").lower()
                summary = str(
                    ann.get("summary")
                    or ann.get("description")
                    or f"Cảnh báo hạ tầng {alertname} tại {instance}"
                )

                self.db.record_infrastructure_alert(
                    alertname=alertname,
                    instance=instance,
                    severity=severity,
                    status=status,
                    summary=summary,
                )

                is_resolved = status == "resolved"
                log_status = "INFRA_RESOLVED" if is_resolved else "INFRA_ALERT"
                prefix = "[HẠ TẦNG HỒI PHỤC]" if is_resolved else "[CẢNH BÁO HẠ TẦNG]"
                action_text = f"{prefix} {alertname} ({severity.upper()}): {summary}"
                self.audit_logs.insert(
                    0,
                    {
                        "time": now_time,
                        "service_id": instance,
                        "scenario": f"Infra:{alertname}",
                        "trigger": "ALERTMANAGER",
                        "fault_class": alertname,
                        "confidence": severity.upper(),
                        "target": instance,
                        "action": action_text,
                        "status": log_status,
                        "actor": "Alertmanager",
                    },
                )
                self.audit_logs = self.audit_logs[:200]
                self.db.record_remediation_action(
                    result_id="alertmanager",
                    service_id=instance,
                    scenario=f"Infra:{alertname}",
                    trigger_mode="ALERTMANAGER",
                    fault_class=alertname,
                    confidence=severity.upper(),
                    target_device=instance,
                    action_text=action_text,
                    status=log_status,
                    actor="Alertmanager",
                )
                parsed_list.append(
                    {
                        "alertname": alertname,
                        "instance": instance,
                        "severity": severity,
                        "status": status,
                        "summary": summary,
                    }
                )
            self._patch_latest_state_unlocked()

        for a in parsed_list:
            self.notifier.notify_infra_alert(
                alertname=a["alertname"],
                instance=a["instance"],
                severity=a["severity"],
                status=a["status"],
                summary=a["summary"],
            )
        return len(parsed_list)

    # =========================================================================
    # Telegram ChatOps Callbacks (chạy trên polling thread của notifier.py)
    # =========================================================================
    def _tg_approve_callback(self, service_id: str, actor: str) -> Tuple[bool, str]:
        with self._lock:
            exists = service_id in self.pending_approvals
        if not exists:
            return False, "Sự cố này đã được xử lý hoặc không còn chờ phê duyệt."
        self.approve_pending(service_id=service_id, actor=actor)
        return True, f"Đã phê duyệt & thực thi chặn cho {service_id}!"

    def _tg_dismiss_callback(self, service_id: str, actor: str) -> Tuple[bool, str]:
        with self._lock:
            exists = service_id in self.pending_approvals
            cd_sec = int(getattr(self, "dismissed_cooldown_seconds", 45))
        if not exists:
            return False, "Sự cố này không còn trong hàng đợi chờ phê duyệt."
        self.dismiss_pending(service_id=service_id, actor=actor)
        return True, f"Đã bỏ qua cảnh báo cho {service_id} (tạm ẩn {cd_sec}s)."

    def _tg_rollback_callback(self, service_id: str, actor: str) -> Tuple[bool, str]:
        with self._lock:
            exists = service_id in self.active_service_rules
        if not exists:
            return False, "Dịch vụ này hiện không còn luật chặn nào."
        self.rollback_service_or_all(service_id=service_id, actor=actor)
        return True, f"Đã gỡ luật chặn (Rollback) cho {service_id}!"

    def _tg_status_summary(self) -> str:
        import html as _html

        with self._lock:
            st = dict(self.latest_state or {})
            mode_txt = "Tự động ứng phó" if self.auto_pilot else "Chờ phê duyệt"
            evals = dict(st.get("service_evaluations") or {})
            active_cnt = len(self.active_service_rules)
            pending_cnt = len(self.pending_approvals)

        icons = {"NORMAL": "🟢", "MEDIUM": "🟡", "HIGH": "🟠", "CRITICAL": "🔴"}
        lines = [
            "📊 <b>Trạng thái AIOps Command Center</b>",
            f"• <b>Chế độ:</b> {_html.escape(mode_txt)}",
            f"• <b>Luật đang chặn:</b> <code>{active_cnt}</code> · <b>Chờ duyệt:</b> <code>{pending_cnt}</code>",
        ]
        for ev in evals.values():
            sev = ev.get("severity_level", "NORMAL")
            m = ev.get("metrics") or {}
            lines.append(
                f"{icons.get(sev, '⚪')} <b>{_html.escape(str(ev.get('service_name', ev.get('service_id'))))}</b>: "
                f"<code>{sev}</code> (Lat {float(m.get('latency', 0)):.1f}ms, Loss {float(m.get('packet_loss', 0)):.1f}%)"
            )
        lines.append(f"<i>Cập nhật: {datetime.now().strftime('%H:%M:%S')}</i>")
        return "\n".join(lines)

    def _tg_pending_summary(self) -> str:
        import html as _html

        with self._lock:
            items = list(self.pending_approvals.values())
        if not items:
            return "✅ Hiện không có sự cố nào đang chờ phê duyệt."
        lines = ["⏳ <b>Danh sách sự cố đang chờ phê duyệt</b>"]
        for p in items:
            lines.append(
                f"• <b>{_html.escape(str(p.get('service_name')))}</b> — "
                f"<code>{_html.escape(str(p.get('fault_class')))}</code> "
                f"({_html.escape(str(p.get('confidence')))}) · Tầng <b>{_html.escape(str(p.get('escalation_tier', 'L1')))}</b>"
            )
        return "\n".join(lines)

    # =========================================================================
    # Cài đặt chung (Hot-Reload runtime + Lưu MongoDB Atlas + Audit Trail)
    # =========================================================================
    def _sync_runtime_from_settings_unlocked(self, cfg: Dict[str, Any]) -> None:
        self.auto_pilot = bool(cfg.get("auto_pilot", True))
        m1_med = round(float(cfg.get("m1_threshold_medium", self.m1_default_th_med)), 4)
        m1_high = round(float(cfg.get("m1_threshold_high", self.m1_default_th_high)), 4)
        m1_crit = round(float(cfg.get("m1_threshold_critical", self.m1_default_th_crit)), 4)
        if 0.35 <= m1_med < m1_high < m1_crit <= 0.95:
            self.m1_th_med = m1_med
            self.m1_th_high = m1_high
            self.m1_th_crit = m1_crit
        self.forecast_threshold = float(cfg.get("forecast_threshold_pct", 60.0)) / 100.0
        self.forecast_critical_pct = max(
            round(self.forecast_threshold * 100.0 + 5.0, 1),
            float(cfg.get("forecast_critical_pct", 80.0)),
        )
        m2_conf_pct = float(cfg.get("m2_confidence_threshold_pct", self.m2_default_conf_pct))
        self.m2_conf_threshold = max(0.50, min(0.95, m2_conf_pct / 100.0))
        self.l3_auto_mitigate = bool(cfg.get("l3_auto_mitigate", True))
        self.l3_min_confidence_pct = float(cfg.get("l3_min_confidence_pct", 80.0))
        self.auto_resolved_cycles = int(cfg.get("auto_resolved_cycles", 2))
        self.incident_cooldown_seconds = float(cfg.get("incident_cooldown_seconds", 12.0))
        self.dismissed_cooldown_seconds = float(cfg.get("dismissed_cooldown_seconds", 45.0))
        self.spike_log_cooldown_seconds = float(cfg.get("spike_log_cooldown_seconds", 18.0))

    def get_model_info(self) -> Dict[str, Any]:
        """Thông số hiện hành và ngưỡng hiệu chuẩn gốc từ file .pkl của 2 Model AI + Dự báo 5m."""
        return {
            "model1_features": len(self.m1_bundle.get("feature_names", [])),
            "model1_thresholds": {
                "MEDIUM": round(self.m1_th_med, 4),
                "HIGH": round(self.m1_th_high, 4),
                "CRITICAL": round(self.m1_th_crit, 4),
            },
            "model2_features": len(self.m2_rca_bundle.get("feature_names", [])),
            "model2_confidence_threshold_pct": round(self.m2_conf_threshold * 100.0, 1),
            "model2_classes": list(self.m2_rca_bundle.get("class_names", [])),
            "calibrated_defaults": {
                "m1_threshold_medium": round(self.m1_default_th_med, 4),
                "m1_threshold_high": round(self.m1_default_th_high, 4),
                "m1_threshold_critical": round(self.m1_default_th_crit, 4),
                "forecast_threshold_pct": 60.0,
                "forecast_critical_pct": 80.0,
                "m2_confidence_threshold_pct": round(self.m2_default_conf_pct, 1),
            },
        }

    def _settings_services_list_unlocked(self) -> List[Dict[str, Any]]:
        return [
            {
                "service_id": s["service_id"],
                "service_name": s.get("service_name", s["service_id"]),
                "service_type": s.get("service_type", "HTTP"),
                "address": s.get("address", "-"),
                "port": s.get("port", 80),
            }
            for s in self.db.services_cache
        ]

    def apply_settings(
        self, payload: Dict[str, Any], actor: str = "admin (Web)"
    ) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
        with self._lock:
            updated, err = self.db.update_system_settings(payload)
            if err or not updated:
                return None, err or "Không thể cập nhật cài đặt"
            self._sync_runtime_from_settings_unlocked(updated)
            custom_cnt = len(self.db.service_alert_rules)
            action_str = (
                f"[CÀI ĐẶT CHUNG] M1({updated['m1_threshold_medium']:.4f}/{updated['m1_threshold_high']:.4f}/"
                f"{updated['m1_threshold_critical']:.4f}), Dự báo 5m(≥{updated['forecast_threshold_pct']}% / "
                f"CRIT≥{updated['forecast_critical_pct']}%), M2 Conf≥{updated['m2_confidence_threshold_pct']}%, "
                f"AlertRules riêng={custom_cnt} dịch vụ, "
                f"L2={updated['escalation_l2_seconds']}s, L3={updated['escalation_l3_seconds']}s "
                f"(Tự bảo vệ: {'Bật' if updated['l3_auto_mitigate'] else 'Tắt'}, ≥{updated['l3_min_confidence_pct']}%), "
                f"Auto-Pilot={'Bật' if updated['auto_pilot'] else 'Tắt'}, "
                f"Auto-Resolved={updated['auto_resolved_cycles']} chu kỳ"
            )
            self.audit_logs.insert(
                0,
                {
                    "time": datetime.now().strftime("%H:%M:%S"),
                    "service_id": "SYSTEM_SETTINGS",
                    "scenario": "SettingsUpdated",
                    "trigger": "SETTINGS",
                    "fault_class": "Normal",
                    "confidence": "100%",
                    "target": "AIOps Command Center",
                    "action": action_str,
                    "status": "READY",
                    "actor": actor,
                },
            )
            self.audit_logs = self.audit_logs[:200]
            self.db.record_remediation_action(
                result_id="settings",
                service_id="SYSTEM_SETTINGS",
                scenario="SettingsUpdated",
                trigger_mode="SETTINGS",
                fault_class="Normal",
                confidence="100%",
                target_device="AIOps Command Center",
                action_text=action_str,
                status="READY",
                actor=actor,
            )
            self.notifier.apply_runtime_settings(updated)
            state = self._patch_latest_state_unlocked()
            srv_rules = self.db.get_service_alert_rules()
            srv_list = self._settings_services_list_unlocked()
        return {
            "settings": updated,
            "service_rules": srv_rules,
            "services": srv_list,
            "telegram": self.notifier.get_status(),
            "model_info": self.get_model_info(),
            "state": state,
        }, None

    def reset_settings(self, actor: str = "admin (Web)") -> Dict[str, Any]:
        with self._lock:
            defaults = self.db.reset_system_settings()
            self._sync_runtime_from_settings_unlocked(defaults)
            action_str = (
                f"[CÀI ĐẶT CHUNG] Đã khôi phục mặc định chuẩn & gỡ toàn bộ AlertRule riêng "
                f"(M1={defaults['m1_threshold_medium']:.4f}/{defaults['m1_threshold_high']:.4f}/{defaults['m1_threshold_critical']:.4f}, "
                f"Dự báo 5m≥{defaults['forecast_threshold_pct']}%, M2≥{defaults['m2_confidence_threshold_pct']}%, L2=30s, L3=60s)"
            )
            self.audit_logs.insert(
                0,
                {
                    "time": datetime.now().strftime("%H:%M:%S"),
                    "service_id": "SYSTEM_SETTINGS",
                    "scenario": "SettingsReset",
                    "trigger": "SETTINGS",
                    "fault_class": "Normal",
                    "confidence": "100%",
                    "target": "AIOps Command Center",
                    "action": action_str,
                    "status": "READY",
                    "actor": actor,
                },
            )
            self.audit_logs = self.audit_logs[:200]
            self.db.record_remediation_action(
                result_id="settings_reset",
                service_id="SYSTEM_SETTINGS",
                scenario="SettingsReset",
                trigger_mode="SETTINGS",
                fault_class="Normal",
                confidence="100%",
                target_device="AIOps Command Center",
                action_text=action_str,
                status="READY",
                actor=actor,
            )
            self.notifier.apply_runtime_settings(defaults)
            state = self._patch_latest_state_unlocked()
            srv_rules = self.db.get_service_alert_rules()
            srv_list = self._settings_services_list_unlocked()
        return {
            "settings": defaults,
            "service_rules": srv_rules,
            "services": srv_list,
            "telegram": self.notifier.get_status(),
            "model_info": self.get_model_info(),
            "state": state,
        }


ENGINE = AIOpsStateEngine()


class DashboardHTTPHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        pass

    def _read_json_body(self) -> Dict[str, Any]:
        try:
            length = int(self.headers.get("Content-Length", 0))
        except (TypeError, ValueError):
            length = 0
        if length <= 0:
            return {}
        # Giới hạn kích thước payload JSON tối đa 1 MB để tránh lạm dụng bộ nhớ
        length = min(length, 1_048_576)
        raw_body = self.rfile.read(length).decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw_body)
            return parsed if isinstance(parsed, dict) else {}
        except Exception:
            return {}

    def _send_json(self, data: Dict[str, Any], status: int = 200) -> None:
        payload = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def _is_local_request(self) -> bool:
        """Kiểm tra request có đến từ localhost (để scripts/verify.sh không bị chặn)."""
        return self.client_address[0] in ("127.0.0.1", "::1", "::ffff:127.0.0.1")

    def _is_alertmanager_source(self) -> bool:
        """Chỉ chấp nhận webhook /alerts từ mạng quản lý OOB (172.20.20.0/24 — Alertmanager .52) hoặc localhost."""
        ip = self.client_address[0]
        if ip.startswith("::ffff:"):
            ip = ip[7:]
        return ip in ("127.0.0.1", "::1") or ip.startswith("172.20.20.")

    def _require_auth(self, admin_only: bool = False) -> Dict[str, Any] | None:
        """
        Xác thực Bearer Token kết hợp đối chiếu trực tiếp RAM cache `Users` (< 0.05ms):
        - Tài khoản bị xóa / đổi mật khẩu / bị khóa (LOCKED) bị thu hồi phiên (401) ngay lập tức.
        - Vai trò (role) và họ tên (full_name) luôn phản ánh trạng thái mới nhất.
        """
        token = extract_bearer_token(self.headers)
        payload = verify_token(token) if token else None
        if not payload:
            self._send_json({"error": "Chưa đăng nhập hoặc phiên đã hết hạn"}, status=401)
            return None

        live_doc = ENGINE.db.get_user_by_username(payload.get("username", ""))
        if not live_doc:
            self._send_json({"error": "Tài khoản không còn tồn tại"}, status=401)
            return None

        token_pfp = str(payload.get("pfp", ""))
        live_pfp = password_fingerprint(str(live_doc.get("password_hash", "")))
        if token_pfp and live_pfp and token_pfp != live_pfp:
            self._send_json({"error": "Mật khẩu đã thay đổi, vui lòng đăng nhập lại"}, status=401)
            return None

        if str(live_doc.get("status", "ACTIVE")).upper() == "LOCKED":
            self._send_json({"error": "Tài khoản đã bị khóa bởi quản trị viên"}, status=401)
            return None

        live_user = ENGINE.db._public_user(live_doc)
        if admin_only and live_user["role"] != "ADMIN":
            self._send_json({"error": "Chỉ ADMIN mới có quyền thao tác"}, status=403)
            return None

        return live_user

    def _send_file(self, file_path: Path) -> None:
        if not file_path.exists() or not file_path.is_file():
            self.send_error(404, "File Not Found")
            return
        mime, _ = mimetypes.guess_type(str(file_path))
        content = file_path.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", f"{mime or 'text/plain'}; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def _serve_frontend(self) -> None:
        index = DIST_DIR / "index.html"
        if not index.exists():
            msg = (
                "Chưa build frontend. Chạy: cd monitoring/aiops-dashboard/frontend "
                "&& npm install && npm run build"
            ).encode("utf-8")
            self.send_response(503)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(msg)))
            self.end_headers()
            self.wfile.write(msg)
            return
        rel = self.path.split("?", 1)[0].lstrip("/")
        target = (DIST_DIR / rel).resolve() if rel else index
        if DIST_DIR.resolve() not in target.parents or not target.is_file():
            target = index
        self._send_file(target)

    def do_GET(self) -> None:
        if self.path.startswith("/api/auth/me"):
            user = self._require_auth()
            if not user:
                return
            self._send_json({"user": user})

        elif self.path.startswith("/api/state"):
            has_bearer = bool(extract_bearer_token(self.headers))
            if has_bearer or not self._is_local_request():
                if not self._require_auth():
                    return
            self._send_json(ENGINE.get_latest_state())

        elif self.path.startswith("/api/database"):

            if not self._require_auth():
                return
            
            # Trả dữ liệu bộ nhớ đệm tức thì (< 2ms), KHÔNG chặn HTTP bằng 8 truy vấn mạng tới MongoDB Atlas mỗi 2 giây!
            with ENGINE._lock:
                payload = {
                    "stats": ENGINE.db.get_collection_stats(),
                    "Services": list(ENGINE.db.services_cache),
                    "AlertRules": list(ENGINE.db.rules_cache),
                    "AIResults": list(ENGINE.db.ai_results_cache[:200]),
                    "Alerts": list(ENGINE.db.alerts_cache[:200]),
                    "RemediationActions": list(ENGINE.db.remediations_cache[:200]),
                }
            self._send_json(payload)

        elif self.path.startswith("/api/services"):
            
            if not self._require_auth(): 
                return
            
            with ENGINE._lock:
                services = list(ENGINE.db.services_cache)
            self._send_json({"Services": services})
        
        elif self.path.startswith("/api/users"):
            if not self._require_auth(admin_only=True):
                return
            with ENGINE._lock:
                users = ENGINE.db.list_users()
            self._send_json({"Users": users})

        elif self.path.startswith("/api/settings"):
            if not self._require_auth(admin_only=True):
                return
            with ENGINE._lock:
                payload = {
                    "settings": ENGINE.db.get_system_settings(),
                    "service_rules": ENGINE.db.get_service_alert_rules(),
                    "services": ENGINE._settings_services_list_unlocked(),
                    "telegram": ENGINE.notifier.get_status(),
                    "model_info": ENGINE.get_model_info(),
                }
            self._send_json(payload)

        elif self.path.startswith("/api/"):
            self.send_error(404, "Unknown API endpoint")
        
        else:
            self._serve_frontend()

    def do_POST(self) -> None:
        body = self._read_json_body()

        if self.path == "/api/auth/login":
            client_ip = self.client_address[0]
            allowed, retry_after = check_login_rate_limit(client_ip)
            if not allowed:
                self._send_json(
                    {"error": f"Thử đăng nhập sai quá nhiều lần. Vui lòng thử lại sau {retry_after}s"},
                    status=429,
                )
                return

            username = str(body.get("username", "")).strip()
            password = str(body.get("password", ""))
            user_doc = ENGINE.db.get_user_by_username(username)

            if not user_doc or not verify_password(password, user_doc.get("password_hash", "")):
                record_login_failure(client_ip)
                self._send_json({"error": "Sai tên đăng nhập hoặc mật khẩu"}, status=401)
                return

            if str(user_doc.get("status", "ACTIVE")).upper() == "LOCKED":
                self._send_json({"error": "Tài khoản đã bị khóa bởi quản trị viên"}, status=403)
                return

            clear_login_failures(client_ip)
            with ENGINE._lock:
                ENGINE.db.record_user_login(user_doc["username"])
                pub_user = ENGINE.db._public_user(user_doc)
                token = create_token(user_doc)

            self._send_json({"token": token, "user": pub_user})
            return

        elif self.path == "/api/auth/logout":
            token = extract_bearer_token(self.headers)
            if token:
                revoke_token(token)
            self._send_json({"status": "ok"})
            return

        elif self.path == "/api/auth/change-password":
            user = self._require_auth(admin_only=False)
            if not user:
                return
            cur_pwd = str(body.get("current_password", ""))
            new_pwd = str(body.get("new_password", ""))
            with ENGINE._lock:
                updated_doc, err = ENGINE.db.change_own_password(user["username"], cur_pwd, new_pwd)
            if err or not updated_doc:
                self._send_json({"error": err or "Không thể đổi mật khẩu"}, status=400)
                return
            old_token = extract_bearer_token(self.headers)
            if old_token:
                revoke_token(old_token)
            new_token = create_token(updated_doc)
            self._send_json({"token": new_token, "user": ENGINE.db._public_user(updated_doc)})
            return
        
        elif self.path == "/alerts":
            # Chỉ cho phép Alertmanager (mạng OOB 172.20.20.0/24), localhost, hoặc ADMIN có token hợp lệ
            if not self._is_alertmanager_source():
                if not self._require_auth(admin_only=True):
                    return
            processed = ENGINE.process_alertmanager_webhook(body)
            self._send_json({"status": "ok", "processed": processed})
            return

        # Toàn bộ API ghi bên dưới bắt buộc phải là ADMIN
        user = self._require_auth(admin_only=True)
        if not user:
            return
        
        actor = f"{user['username']} (Web)"

        if self.path == "/api/policy":
            thr_val: Optional[float] = None
            if "threshold" in body and body["threshold"] is not None:
                try:
                    thr_val = float(body["threshold"])
                except (TypeError, ValueError):
                    self._send_json({"error": "Ngưỡng dự báo phải là số hợp lệ (40 – 90%)"}, status=400)
                    return
                if thr_val < 40.0 or thr_val > 90.0:
                    self._send_json({"error": "Ngưỡng dự báo 5 phút phải nằm trong khoảng 40 – 90%"}, status=400)
                    return
            auto_val = bool(body["auto_pilot"]) if "auto_pilot" in body else None
            with ENGINE._lock:
                if thr_val is not None:
                    ENGINE.forecast_threshold = thr_val / 100.0
                    if ENGINE.forecast_critical_pct < thr_val + 5.0:
                        ENGINE.forecast_critical_pct = round(min(98.0, thr_val + 5.0), 1)
                if auto_val is not None:
                    ENGINE.auto_pilot = auto_val
                ENGINE.db.update_policy_rule(threshold_pct=thr_val, auto_pilot=auto_val)
                state = ENGINE._patch_latest_state_unlocked()
            self._send_json(state)

        elif self.path == "/api/approve":
            state = ENGINE.approve_pending(service_id=body.get("service_id"), actor=actor)
            self._send_json(state)

        elif self.path == "/api/dismiss":
            state = ENGINE.dismiss_pending(service_id=body.get("service_id"), actor=actor)
            self._send_json(state)

        elif self.path == "/api/rollback":
            state = ENGINE.rollback_service_or_all(
                service_id=body.get("service_id"),
                fault_class=body.get("fault_class"),
                actor=actor,
            )
            self._send_json(state)

        elif self.path == "/api/telegram/test":
            ok, msg = ENGINE.notifier.send_test_message(actor=actor)
            self._send_json(
                {"ok": ok, "message": msg, "telegram": ENGINE.notifier.get_status()},
                status=200 if ok else 400,
            )

        elif self.path == "/api/settings/reset":
            res = ENGINE.reset_settings(actor=actor)
            self._send_json(res)
        
        elif self.path.startswith("/api/services"):
            try:
                with ENGINE._lock:
                    ENGINE.db.create_service(body)
                    services_snap = [dict(s) for s in ENGINE.db.services_cache]
                    state = ENGINE._patch_latest_state_unlocked()
            except ValueError as exc:
                self._send_json({"error": str(exc)}, status=400)
                return
            if ENGINE.lab_running and ENGINE.dataplane_ready:
                threading.Thread(
                    target=ENGINE.collector.ensure_services_registered,
                    args=(services_snap,),
                    daemon=True,
                ).start()
            self._send_json(state)

        elif self.path.rstrip("/") == "/api/users":
            with ENGINE._lock:
                created, err = ENGINE.db.create_user(body)
                users = ENGINE.db.list_users()
            if err:
                self._send_json({"error": err}, status=400)
                return
            self._send_json({"user": created, "Users": users}, status=201)

        else:
            self.send_error(404, "Unknown API endpoint")

    def do_PUT(self) -> None:
        body = self._read_json_body()
        if self.path.startswith("/api/services"):
            
            if not self._require_auth(admin_only=True):
                return
            
            parts = self.path.split("?", 1)[0].rstrip("/").split("/")
            sid = urllib.parse.unquote(parts[3]) if len(parts) > 3 else str(body.get("service_id", ""))
            try:
                with ENGINE._lock:
                    updated = ENGINE.db.update_service(sid, body)
                    if updated is None:
                        self._send_json({"error": f"Không tìm thấy dịch vụ '{sid}'"}, status=404)
                        return
                    services_snap = [dict(s) for s in ENGINE.db.services_cache]
                    state = ENGINE._patch_latest_state_unlocked()
            except ValueError as exc:
                self._send_json({"error": str(exc)}, status=400)
                return
            if ENGINE.lab_running and ENGINE.dataplane_ready:
                threading.Thread(
                    target=ENGINE.collector.ensure_services_registered,
                    args=(services_snap,),
                    daemon=True,
                ).start()
            self._send_json(state)

        elif self.path.startswith("/api/users"):
            user = self._require_auth(admin_only=True)
            if not user:
                return
            parts = self.path.split("?", 1)[0].rstrip("/").split("/")
            uname = urllib.parse.unquote(parts[3]) if len(parts) > 3 else str(body.get("username", ""))
            with ENGINE._lock:
                updated, err = ENGINE.db.update_user(uname, body, current_username=user["username"])
                users = ENGINE.db.list_users()
            if err:
                self._send_json({"error": err}, status=400)
                return
            self._send_json({"user": updated, "Users": users})

        elif self.path.startswith("/api/settings"):
            user = self._require_auth(admin_only=True)
            if not user:
                return
            res, err = ENGINE.apply_settings(body, actor=f"{user['username']} (Web)")
            if err or not res:
                self._send_json({"error": err or "Cập nhật cài đặt thất bại"}, status=400)
                return
            self._send_json(res)

        else:
            self.send_error(404, "Unknown API endpoint")

    def do_DELETE(self) -> None:
        body = self._read_json_body()
        if self.path.startswith("/api/services"):
            user = self._require_auth(admin_only=True)
            if not user:
                return
            actor = f"{user['username']} (Web)"
            parts = self.path.split("?", 1)[0].rstrip("/").split("/")
            sid = urllib.parse.unquote(parts[3]) if len(parts) > 3 else str(body.get("service_id", ""))
            removed_rule: Optional[Dict[str, Any]] = None
            remaining_rules: List[Dict[str, Any]] = []
            had_pending = False
            with ENGINE._lock:
                deleted = ENGINE.db.delete_service(sid)
                if not deleted:
                    self._send_json(
                        {"error": "Không thể xóa dịch vụ (phải giữ tối thiểu 1 dịch vụ hoặc không tìm thấy)"},
                        status=400,
                    )
                    return
                ENGINE.service_windows.pop(sid, None)
                ENGINE.service_score_windows.pop(sid, None)
                removed_rule = ENGINE.active_service_rules.pop(sid, None)
                remaining_rules = list(ENGINE.active_service_rules.values())
                had_pending = ENGINE.pending_approvals.pop(sid, None) is not None
                ENGINE.alerted_services.pop(sid, None)
                ENGINE.incident_cooldown.pop(sid, None)
                ENGINE.dismissed_cooldown.pop(sid, None)
                state = ENGINE._patch_latest_state_unlocked()
            # Nếu dịch vụ vừa xóa đang có luật chặn iptables -> gỡ sạch luật khỏi container NGOÀI lock
            if removed_rule is not None:
                threading.Thread(
                    target=execute_service_rollback,
                    args=(removed_rule,),
                    kwargs={"remaining_rules": remaining_rules},
                    daemon=True,
                ).start()
                ENGINE.notifier.sync_rule_rolled_back(sid, actor)
            if had_pending:
                ENGINE.notifier.sync_pending_resolved(
                    sid,
                    f"🗑️ Dịch vụ đã được xóa bởi {actor} lúc {datetime.now().strftime('%H:%M:%S')}",
                )
            self._send_json(state)
        
        elif self.path.startswith("/api/users"):
            user = self._require_auth(admin_only=True)
            if not user:
                return
            parts = self.path.split("?", 1)[0].rstrip("/").split("/")
            uname = urllib.parse.unquote(parts[3]) if len(parts) > 3 else str(body.get("username", ""))
            with ENGINE._lock:
                ok, err = ENGINE.db.delete_user(uname, current_username=user["username"])
                users = ENGINE.db.list_users()
            if not ok:
                self._send_json({"error": err}, status=400)
                return
            self._send_json({"status": "ok", "Users": users})
        
        else:
            self.send_error(404, "Unknown API endpoint")


def main() -> None:
    import signal
    import subprocess

    my_pid = os.getpid()
    parent_pid = os.getppid()
    try:
        out = subprocess.check_output(["pgrep", "-f", "aiops-dashboard/backend/app.py"], text=True)
        for p in out.splitlines():
            p = p.strip()
            if not p:
                continue
            pid_int = int(p)
            if pid_int in (my_pid, parent_pid):
                continue
            try:
                cmdline = Path(f"/proc/{pid_int}/cmdline").read_bytes().decode("utf-8", errors="ignore")
                argv0 = cmdline.split("\x00", 1)[0]
                if "python" in os.path.basename(argv0):
                    os.kill(pid_int, signal.SIGKILL)
            except Exception:
                pass
        time.sleep(0.4)
    except Exception:
        pass

    host = "0.0.0.0"
    port = int(os.environ.get("AIOPS_PORT", "5000"))
    ThreadingHTTPServer.allow_reuse_address = True
    server = ThreadingHTTPServer((host, port), DashboardHTTPHandler)
    print("=" * 78)
    print(f"[✓] AIOps Command Center (100% DỮ LIỆU THẬT) đang chạy tại: http://localhost:{port}")
    print(
        f"    (Containerlab: {'UP' if ENGINE.lab_running else 'OFFLINE'} | "
        f"Data Plane eth1: {'READY' if ENGINE.dataplane_ready else 'CẦN sudo ./scripts/deploy.sh'})"
    )
    print("=" * 78)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[!] Đã dừng AIOps Command Center.")
        server.server_close()


if __name__ == "__main__":
    main()
