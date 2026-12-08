"""E10a evasion and E10b calibration poisoning on the original frozen T2882 A0 ensemble.

The source run is read only. No model weight, risk model, grid, start index or certificate is changed.
E10a follows the frozen preregistration (white-box L-infinity PGD on A0, eps 0.01/0.02/0.05/0.10,
10 steps, step multiplier 2.5, seed 2027). The frozen v1 confident attack is mathematically the same
as the untargeted attack under sign-PGD, so the v8.1.1 corrected attack (pgd_confident_v2, lambda 1.0)
is used instead and recorded as a deviation. E10b reproduces the frozen cmd_poison_d1 procedure.
"""

from __future__ import annotations

import hashlib
import json
import os
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from tempfile import NamedTemporaryFile
from zipfile import ZipFile

import numpy as np
import pandas as pd

from ecg_af import constants as K
from frozen_a0_source import ALPHA, ALPHA_FN, COMBO, DELTA, SOURCE_ID, SOURCE_SHA, read, sha, verify_source


A0 = Path("d1/systems/A0")
CERT = "d1/certificate.json"
CERT_SHA = "67fd095b371b63047d63f352c5c07167abac569a9acacb494f5c50e7a50a182b"
C17_SHA = "25fdbab36bb6724b66a4d2c26ff89f6b9d6ff87e6aed714d24cf5bf071cd1255"
PUBLIC = "https://physionet.org/files/"
SECTIONS = ("E10a", "E10b")
STAGES = {"CHECK", "ALL", *SECTIONS}
RISK_NAMES = ("M1", "M2", "M3")
POLICY_ORDER = ("M0", "M1", "M2", "M3", "M4", "B1_SGR", "B2_CRC")
ATTACKS = ("pgd_untargeted", "pgd_confident_v2")
CONF_V2_LAMBDA = 1.0
EXTRA_MODULES = ("security", "stats")
T_N = 2882
WAVE_EXTS = (".hea", ".mat")
DEVIATION = ("E10a pgd_confident: the frozen v1 objective is a monotone function of the ensemble mean "
             "probability, so its sign gradient equals pgd_untargeted. The v8.1.1 corrected attack "
             "pgd_confident_v2 (mean per-model log wrong-class probability minus 1.0 x between-model SD) "
             "is used, as already recorded for v8.1.1 and preregistered in v9. Other systems' transfer "
             "attacks are not run; A0 only.")


# ───────────────────────── file helpers ─────────────────────────
def now():
    return datetime.now(timezone.utc).isoformat()


def check_hash(path, expected):
    if not Path(path).is_file():
        raise FileNotFoundError(f"Required file missing: {path}")
    actual = sha(path)
    if actual != expected:
        raise ValueError(f"SHA-256 mismatch: {path}")
    return actual


def write_atomic(path, writer):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile(dir=path.parent, prefix=".writing_", delete=False) as f:
        tmp = Path(f.name)
    try:
        writer(tmp)
        tmp.replace(path)
    finally:
        tmp.unlink(missing_ok=True)


def save_json(path, obj):
    text = json.dumps(obj, ensure_ascii=False, indent=2, allow_nan=False, default=_json_default) + "\n"
    write_atomic(path, lambda tmp: tmp.write_text(text, encoding="utf-8"))


def _json_default(x):
    if isinstance(x, (np.integer,)):
        return int(x)
    if isinstance(x, (np.floating,)):
        return None if not np.isfinite(x) else float(x)
    if isinstance(x, (np.bool_,)):
        return bool(x)
    raise TypeError(type(x))


def save_csv(path, frame):
    write_atomic(path, lambda tmp: frame.to_csv(tmp, index=False, lineterminator="\n"))


def save_text(path, content):
    write_atomic(path, lambda tmp: tmp.write_text(content, encoding="utf-8"))


def md_table(df, digits=4):
    cols = list(df.columns)
    lines = ["| " + " | ".join(map(str, cols)) + " |", "|" + "|".join("---" for _ in cols) + "|"]
    for row in df.itertuples(index=False):
        cells = []
        for v in row:
            if isinstance(v, (float, np.floating)):
                cells.append("–" if not np.isfinite(v) else f"{v:.{digits}f}")
            elif v is None:
                cells.append("–")
            else:
                cells.append(str(v))
        lines.append("| " + " | ".join(cells) + " |")
    return "\n".join(lines)


def section_metadata(out, signature):
    path = out / "INPUTS.json"
    if path.is_file() and read(path) != signature:
        raise ValueError(f"Inputs or runtime changed for {out}. Restore them or choose a new OUTPUT.")
    if not path.is_file():
        save_json(path, signature)


def completed(out):
    path = out / "COMPLETE.json"
    if not path.is_file():
        return False
    for name, expected in read(path)["sha256"].items():
        check_hash(out / name, expected)
    print(f"Existing results verified: {out.name}", flush=True)
    return True


def mark_complete(out, names):
    save_json(out / "COMPLETE.json", {"completed_at_utc": now(),
                                     "sha256": {name: sha(out / name) for name in names}})


# ───────────────────────── frozen inputs ─────────────────────────
def frozen_inputs(source, code_root):
    check_hash(source / CERT, CERT_SHA)
    pre, dev, hashes = verify_source(source, code_root)
    expected = pre["file_sha256"]
    for rel in ("d1/manifest_public.csv", "d1/sealed/seal.json",
                *(f"{A0.as_posix()}/dev/risk_models/{p}.joblib" for p in RISK_NAMES)):
        hashes[rel] = check_hash(source / rel, expected[rel])
    for module in ("__init__", "augment", "constants", "datasets", "io_utils", "ltt", "model", "risk",
                   "signals", "uncertainty", *EXTRA_MODULES):
        rel = f"ecg_af/{module}.py"
        hashes["code/" + rel] = check_hash(code_root / rel, pre["code_sha256"][rel])
    if not (source / "d1/E1/E1_report.md").is_file():
        raise FileNotFoundError("The original E1 evaluation report is required.")
    cert = read(source / CERT)
    policies = cert["systems"]["A0"][COMBO]["policies"]
    baselines = cert.get("baselines", {})
    if dev.get("bsqi_min") is None:
        raise ValueError("Frozen A0 bsqi_min missing.")
    return pre, dev, policies, baselines, dict(sorted(hashes.items()))


def sealed_split(source, pre, split, expected_n):
    """Load the existing A0 score table and check its labels against the sealed split hash."""
    manifest = pd.read_csv(source / "d1/manifest_public.csv")
    frame = pd.read_csv(source / A0 / f"{split}_scored.csv")
    frozen = manifest.loc[manifest.split.eq(split)]
    if (len(frame) != expected_n or frame.record_id.duplicated().any() or not frame.split.eq(split).all()
            or frame.record_id.tolist() != frozen.record_id.tolist()
            or frame.processing_status.tolist() != frozen.processing_status.tolist()):
        raise ValueError(f"The existing {split} score table and the frozen {split} split disagree.")
    if not frame.y_af.isin((0, 1)).all():
        raise ValueError(f"Invalid {split} AF label.")
    fields = ["record_id", "split", "label_original", "y_af"]
    seal = pre["data"]["seal"]["files"][split]["sha256"]
    for label_type in (float, int):
        csv = frame[fields].astype({"y_af": label_type}).to_csv(index=False, lineterminator="\n")
        if hashlib.sha256(csv.encode("utf-8")).hexdigest() == seal:
            break
    else:
        raise ValueError(f"{split} labels in the score table do not reproduce the frozen {split} seal.")
    return frame


def to_bool(series):
    if series.dtype == bool:
        return series
    return series.astype(str).str.strip().str.lower().isin(("true", "1", "1.0"))


# ───────────────────────── policies ─────────────────────────
def policy_masks(d, policies, baselines):
    """Return {policy: (mask, original_C_certified, tau)} with the frozen certificate taus."""
    from ecg_af.ltt import provided

    forced = d.forced_abstain.to_numpy(dtype=bool)
    out = {"M0": (provided(d, "M0", None), None, None)}
    for m in ("M1", "M2", "M3", "M4"):
        v = policies[m]
        out[m] = (provided(d, m, v["tau"] if v["certified"] else None), bool(v["certified"]), v["tau"])

    def thr(col, tau):
        if tau is None:
            return np.zeros(len(d), dtype=bool)
        v = d[col].astype(float).to_numpy()
        return (~forced) & np.isfinite(v) & (v <= tau)

    for name, col in (("B1_SGR", K.SGR["score"]), ("B2_CRC", "s_" + K.CRC["score"])):
        b = baselines.get(name)
        if b is not None:
            tau = b["tau"] if b["certified"] else None
            out[name] = (thr(col, tau), bool(b["certified"]), b["tau"])
    return out


# ───────────────────────── scoring ─────────────────────────
def load_scoring(source, dev, device):
    import joblib
    from ecg_af.model import load_ensemble

    models = load_ensemble(source / A0 / "models", device, n=dev["n_models"])
    risks = {p: joblib.load(source / A0 / "dev/risk_models" / f"{p}.joblib") for p in RISK_NAMES}
    return models, risks


def score(frame, windows, models, risks, dev, device):
    """Frozen A0 scoring: U from 5 TTA views, s_M1..M3 from frozen risk models, s_M4 frozen rule."""
    from ecg_af.uncertainty import u_from_view_logits, view_logits

    d = frame.reindex(columns=list(dict.fromkeys([*frame.columns, *K.Q_FEATURES]))).copy()
    d["forced_abstain"] = d.processing_status.ne("OK")
    ok = np.flatnonzero(~d.forced_abstain.to_numpy())
    for c in ("p_af", "pred_af", *K.U_FEATURES):
        d[c] = np.nan
    for policy in (*RISK_NAMES, "M4"):
        d[f"s_{policy}"] = np.inf
    if len(ok):
        w = np.asarray(windows, dtype=np.float32)[ok]
        u = u_from_view_logits(view_logits(models, w, device), dev["temperatures"],
                               dev["t_af"], dev["tta"], dev["n_models"])
        if not u.pred_af.isin((0, 1)).all() or not np.isfinite(u.p_af).all():
            raise ValueError("Invalid frozen A0 predictions.")
        for c in u.columns:
            d.loc[ok, c] = u[c].to_numpy()
        features = pd.concat([d.loc[ok, K.Q_FEATURES].reset_index(drop=True), u.reset_index(drop=True)], axis=1)
        for policy, risk in risks.items():
            values = risk["clf"].predict_proba(risk["features"].transform(features))[:, 1]
            if not np.isfinite(values).all():
                raise ValueError(f"Invalid A0 {policy} score.")
            d.loc[ok, f"s_{policy}"] = values
    forced = d.forced_abstain.to_numpy(dtype=bool)
    elig = ((~forced) & (d.q_bsqi.astype(float) >= dev["bsqi_min"]).to_numpy()
            & d.q_hr.astype(float).between(*K.M4_HR).to_numpy()
            & (d.q_detect_fail.astype(float) == 0).to_numpy())
    d["m4_eligible"] = elig
    d["s_M4"] = np.where(elig, d.u_msp.astype(float), np.inf)
    return d


# ───────────────────────── attack ─────────────────────────
def pgd(models, temps, x_norm, y, eps, steps, mode, seed, device="cpu", batch=128):
    """L-infinity sign-PGD on A0 (normalised input units). Same random start and step rule as the
    frozen ecg_af.security.pgd; mode pgd_confident_v2 uses the v8.1.1 corrected objective."""
    import torch

    if mode not in ATTACKS:
        raise ValueError(mode)
    for m in models:
        m.eval()
        for p in m.parameters():
            p.requires_grad_(False)
    T = torch.tensor(np.asarray(temps, np.float32), device=device)
    gen = torch.Generator(device="cpu").manual_seed(seed)
    out = []
    step = K.ADV["step_mult"] * eps / steps
    for i in range(0, len(x_norm), batch):
        x0 = torch.from_numpy(np.asarray(x_norm[i:i + batch], np.float32)).to(device)
        yt = torch.from_numpy(np.asarray(y[i:i + batch], np.float32)).to(device)
        d = ((torch.rand(x0.shape, generator=gen) * 2 - 1) * eps).to(device)
        for _ in range(steps):
            d.requires_grad_(True)
            logits = torch.stack([m(x0 + d) for m in models], 1) / T[None, :]
            if mode == "pgd_confident_v2":
                wrong = (1 - yt)[:, None]
                pi = torch.sigmoid(logits).clamp(1e-6, 1 - 1e-6)
                p_wrong = wrong * pi + (1 - wrong) * (1 - pi)
                spread = p_wrong.std(1, unbiased=False) if p_wrong.shape[1] > 1 else torch.zeros_like(p_wrong[:, 0])
                obj = torch.log(p_wrong).mean(1) - CONF_V2_LAMBDA * spread
            else:
                pbar = torch.sigmoid(logits).mean(1).clamp(1e-6, 1 - 1e-6)
                obj = -(yt * torch.log(pbar) + (1 - yt) * torch.log(1 - pbar))
            g, = torch.autograd.grad(obj.sum(), d)
            d = (d + step * g.sign()).clamp(-eps, eps).detach()
        out.append(d.cpu().numpy())
    return np.concatenate(out) if out else np.zeros((0, K.LENGTH), np.float32)


def _quality_job(args):
    """Q recomputation for one attacked record, identical to ecg_af.security.adversarial_inputs."""
    from ecg_af.signals import filtered_quality, raw_quality

    raw_adv, center_adv, adc = args
    try:
        q = raw_quality(raw_adv, K.TARGET_FS, adc)
        q.update(filtered_quality(center_adv))
        q["status"] = "OK"
    except Exception as exc:  # same broad catch as the frozen adversarial_inputs
        q = {"status": str(exc)[:60]}
    return q


def adversarial_inputs(windows, raw_centers, delta_norm, adc_vals, workers=1):
    """Frozen ecg_af.security.adversarial_inputs with optional process parallelism for Q."""
    from ecg_af.security import window_scale

    s = K.TTA_SHIFT
    center = windows[:, s:s + K.LENGTH]
    d_mv = delta_norm * window_scale(center)
    w_adv = windows.copy()
    w_adv[:, s:s + K.LENGTH] = center + d_mv
    jobs = [(raw_centers[i] + d_mv[i], w_adv[i, s:s + K.LENGTH], adc_vals[i]) for i in range(len(windows))]
    qs = None
    if workers > 1:
        import multiprocessing as mp
        import sys

        if _quality_job.__module__ in sys.modules:
            try:
                with ProcessPoolExecutor(max_workers=workers, mp_context=mp.get_context("fork")) as pool:
                    qs = list(pool.map(_quality_job, jobs, chunksize=16))
            except Exception as exc:  # fall back to the serial frozen path
                print(f"병렬 Q 재계산 실패, 순차로 진행: {type(exc).__name__}", flush=True)
                qs = None
    if qs is None:
        qs = [_quality_job(j) for j in jobs]
    return w_adv.astype(np.float32), qs, float(np.mean(np.abs(d_mv))) if len(d_mv) else 0.0


# ───────────────────────── E10a data ─────────────────────────
def cinc17_paths(cache, ids):
    root = cache / "cinc2017"
    archive = root / "training2017.zip"
    download(PUBLIC + "challenge-2017/1.0.0/training2017.zip", archive, C17_SHA)
    waves = root / "training2017"
    waves.mkdir(parents=True, exist_ok=True)
    with ZipFile(archive) as z:
        for rid in ids:
            for ext in WAVE_EXTS:
                item = z.getinfo(f"training2017/{rid}{ext}")
                path = waves / f"{rid}{ext}"
                if not path.is_file() or path.read_bytes() != z.read(item):
                    write_atomic(path, lambda tmp: tmp.write_bytes(z.read(item)))
    return waves


def download(url, path, expected=None):
    import requests
    from requests.adapters import HTTPAdapter
    from urllib3.util.retry import Retry

    if path.is_file():
        return check_hash(path, expected) if expected else sha(path)

    def transfer(tmp):
        with requests.Session() as session:
            session.mount("https://", HTTPAdapter(max_retries=Retry(
                total=3, backoff_factor=1, status_forcelist=(429, 500, 502, 503, 504))))
            with session.get(url, timeout=(20, 120), stream=True) as response:
                response.raise_for_status()
                with tmp.open("wb") as file:
                    for block in response.iter_content(1 << 20):
                        file.write(block)
        if expected:
            check_hash(tmp, expected)

    print(f"Downloading {url}", flush=True)
    write_atomic(path, transfer)
    return sha(path) if not expected else expected


def read_inputs(record_id, wave_root, q_adc_sat):
    """Same windows as the D1 cache (process_record) and the same raw centre as cmd_attack_d1."""
    from ecg_af.signals import center_bounds, process_array, read_ecg

    x, fs, adc = read_ecg(wave_root / record_id)
    if abs(fs - K.TARGET_FS) > 1e-9:
        raise ValueError(f"CinC 2017 record is not {K.TARGET_FS} Hz: {record_id}")
    if not np.isclose(np.nan if adc is None else adc, q_adc_sat, rtol=0, atol=1e-12, equal_nan=True):
        raise ValueError(f"ADC quality feature disagrees with E1: {record_id}")
    win, q, _, _ = process_array(x, fs, adc)
    s0, e0 = center_bounds(len(x), K.LENGTH)
    return win.astype(np.float32), np.asarray(x[s0:e0], np.float64), adc, q


def prepare_e10a_inputs(out, eligible, wave_root):
    path = out / "inputs.npz"
    receipt = out / "inputs.json"
    if receipt.is_file():
        meta = read(receipt)
        check_hash(path, meta["sha256"])
        z = np.load(path, allow_pickle=False)
        if z["record_id"].tolist() != eligible.record_id.tolist():
            raise ValueError("Saved E10a inputs have different record IDs.")
        adc = [None if not np.isfinite(v) else float(v) for v in z["adc"]]
        return z["windows"], z["raw"], adc, pd.read_csv(out / "clean_Q.csv", float_precision="round_trip")
    wins, raws, adcs, qs = [], [], [], []
    with ThreadPoolExecutor(max_workers=2) as pool:
        jobs = [pool.submit(read_inputs, r.record_id, wave_root, r.q_adc_sat) for r in eligible.itertuples()]
        for i, job in enumerate(jobs):
            w, x, a, q = job.result()
            wins.append(w)
            raws.append(x)
            adcs.append(a)
            qs.append({c: q.get(c, np.nan) for c in K.Q_FEATURES})
            if (i + 1) % 500 == 0:
                print(f"E10a 입력 {i + 1:,}/{len(eligible):,}건", flush=True)
    windows = np.asarray(wins, np.float32)
    raw = np.asarray(raws, np.float64)
    adc_arr = np.asarray([np.nan if a is None else a for a in adcs], np.float64)
    qframe = pd.DataFrame(qs)
    qframe.insert(0, "record_id", eligible.record_id.to_numpy())
    save_csv(out / "clean_Q.csv", qframe)

    def writer(tmp):
        with tmp.open("wb") as f:
            np.savez(f, record_id=eligible.record_id.to_numpy().astype(str), windows=windows, raw=raw, adc=adc_arr)

    write_atomic(path, writer)
    save_json(receipt, {"sha256": sha(path), "n": len(eligible)})
    return windows, raw, adcs, qframe


# ───────────────────────── E10a analysis ─────────────────────────
def boot_ci(x, rng, B):
    x = np.asarray(x, dtype=float)
    if len(x) == 0:
        return np.nan, np.nan
    idx = rng.integers(0, len(x), size=(B, len(x)))
    m = x[idx].mean(axis=1)
    lo, hi = np.quantile(m, [.025, .975])
    return float(lo), float(hi)


def e10a_results(scored, policies, baselines, B):
    """Per condition and policy: coverage, R, R_FN, C_AF, silent error rate, and the paired change
    against the zero-perturbation control on the same path."""
    from ecg_af.ltt import counts, metrics

    rng = np.random.default_rng(42)
    control = scored[("clean_path", 0.0)]
    ctl_masks = policy_masks(control, policies, baselines)
    ctl_wrong = control.pred_af.to_numpy(float) != control.y_af.to_numpy(float)
    ctl_wrong &= ~control.forced_abstain.to_numpy(bool)
    rows, pairs = [], []
    for (atk, eps), d in scored.items():
        wrong = (d.pred_af.to_numpy(float) != d.y_af.to_numpy(float)) & ~d.forced_abstain.to_numpy(bool)
        new_wrong = wrong & ~ctl_wrong
        masks = policy_masks(d, policies, baselines)
        for m in POLICY_ORDER:
            if m not in masks:
                continue
            tk, certified, tau = masks[m]
            mt = metrics(counts(d, tk), DELTA)
            silent = tk & wrong
            rows.append({
                "policy": m, "attack": atk, "eps": eps, "original_C_certified": certified, "frozen_tau": tau,
                "n_total": mt["n_total"], "n_failed_inputs": int(d.forced_abstain.sum()),
                "M0_error_rate": float(wrong.mean()), "n": mt["n"], "coverage": mt["coverage"],
                "k": mt["k"], "R": mt["R"], "n_af": mt["n_af"], "k_fn": mt["k_fn"], "R_FN": mt["R_FN"],
                "C_AF": mt["C_AF"], "n_silent_errors": int(silent.sum()),
                "silent_error_rate": float(silent.mean()),
                "n_attack_induced_errors": int(new_wrong.sum()),
                "attack_induced_errors_provided": int((new_wrong & tk).sum()),
                "attack_induced_errors_abstained_frac": (float((new_wrong & ~tk).sum() / new_wrong.sum())
                                                         if new_wrong.sum() else np.nan),
                "R_exceeds_alpha": (mt["R"] is not None and mt["R"] > ALPHA),
                "R_FN_exceeds_alpha_fn": (mt["R_FN"] is not None and mt["R_FN"] > ALPHA_FN),
            })
            if atk != "clean_path":
                diff = silent.astype(float) - (ctl_masks[m][0] & ctl_wrong).astype(float)
                lo, hi = boot_ci(diff, rng, B)
                cov = tk.astype(float) - ctl_masks[m][0].astype(float)
                clo, chi = boot_ci(cov, rng, B)
                pairs.append({"policy": m, "attack": atk, "eps": eps,
                              "delta_silent_error_rate": float(diff.mean()), "ci95_low": lo, "ci95_high": hi,
                              "delta_coverage": float(cov.mean()), "coverage_ci95_low": clo,
                              "coverage_ci95_high": chi})
    return pd.DataFrame(rows), pd.DataFrame(pairs)


def plot_e10a(result, path):
    import matplotlib.pyplot as plt

    fig, axes = plt.subplots(2, len(ATTACKS), figsize=(11, 7), sharex=True)
    ctl = result[result.attack.eq("clean_path")].set_index("policy")
    for col, atk in enumerate(ATTACKS):
        for row, (metric, label) in enumerate((("silent_error_rate", "Provided and wrong / all (%)"),
                                               ("coverage", "Provision (%)"))):
            ax = axes[row, col]
            for policy in POLICY_ORDER:
                d = result[result.attack.eq(atk) & result.policy.eq(policy)].sort_values("eps")
                if d.empty:
                    continue
                xs = [0.0, *d.eps]
                ys = [ctl.loc[policy, metric], *d[metric]]
                ax.plot(xs, 100 * pd.to_numeric(pd.Series(ys)), ".-", label=policy)
            ax.grid(alpha=.2)
            if col == 0:
                ax.set_ylabel(label)
            if row == 0:
                ax.set_title(atk)
            if row == 1:
                ax.set_xlabel("eps (normalised units)")
    axes[0, 0].legend(fontsize=8)
    fig.tight_layout()
    try:
        write_atomic(path, lambda tmp: fig.savefig(tmp, format="png", dpi=160))
    finally:
        plt.close(fig)


def execute_e10a(source, out, cache, pre, dev, policies, baselines, signature, device, workers):
    from ecg_af.signals import model_normalize

    t = sealed_split(source, pre, "T", T_N)
    eligible = t.loc[t.processing_status.eq("OK"),
                     ["record_id", "split", "label_original", "y_af", "q_adc_sat"]].reset_index(drop=True)
    signature = dict(signature, T_scored_sha256=sha(source / A0 / "T_scored.csv"), wave_archive_sha256=C17_SHA,
                     attacks=list(ATTACKS), eps=list(K.ADV["eps"]), steps=K.ADV["steps"],
                     step_mult=K.ADV["step_mult"], seed=K.ADV["seed"], conf_v2_lambda=CONF_V2_LAMBDA)
    section_metadata(out, signature)
    if completed(out):
        return
    print(f"E10a | T {len(t):,}건 중 처리 성공 {len(eligible):,}건", flush=True)
    waves = cinc17_paths(cache, eligible.record_id)
    windows, raw, adcs, clean_q = prepare_e10a_inputs(out, eligible, waves)
    models, risks = load_scoring(source, dev, device)
    base = eligible[["record_id", "split", "label_original", "y_af"]].copy()
    xn = model_normalize(windows[:, K.TTA_SHIFT:K.TTA_SHIFT + K.LENGTH])
    y = eligible.y_af.to_numpy(float)
    conditions = [("clean_path", 0.0)] + [(a, float(e)) for a in ATTACKS for e in K.ADV["eps"]]
    scored = {}
    for atk, eps in conditions:
        path = out / "conditions" / f"{atk}_{eps:.2f}.csv"
        receipt = path.with_suffix(".json")
        if receipt.is_file():
            check_hash(path, read(receipt)["sha256"])
            d = pd.read_csv(path, float_precision="round_trip")
            if d.record_id.tolist() != eligible.record_id.tolist():
                raise ValueError(f"Saved condition has wrong record IDs: {path}")
            d["forced_abstain"] = to_bool(d.forced_abstain)
        else:
            print(f"E10a {atk} ε={eps}", flush=True)
            if atk == "clean_path":
                delta = np.zeros_like(xn)
            else:
                delta = pgd(models, dev["temperatures"], xn, y, eps, K.ADV["steps"], atk, K.ADV["seed"], device)
            w_adv, qs, mean_mv = adversarial_inputs(windows, raw, delta, adcs, workers)
            qf = pd.DataFrame(qs).reindex(columns=[*K.Q_FEATURES, "status"])
            frame = base.copy()
            for c in K.Q_FEATURES:
                frame[c] = qf[c].to_numpy()
            frame["processing_status"] = qf["status"].fillna("Q_FAILED").to_numpy()
            d = score(frame, w_adv, models, risks, dev, device)
            d.insert(4, "attack", atk)
            d.insert(5, "eps", eps)
            d["mean_abs_delta_mV"] = mean_mv
            d["linf_delta_norm"] = float(np.max(np.abs(delta))) if len(delta) else 0.0
            save_csv(path, d)
            save_json(receipt, {"sha256": sha(path)})
        scored[(atk, eps)] = d
        print(f"E10a {atk} ε={eps} 완료 | 처리 실패 {int(d.forced_abstain.sum())}건", flush=True)
    # Reproduction check of the zero-perturbation path against the original E1 T scores.
    ctl = scored[("clean_path", 0.0)]
    ref = t.set_index("record_id").loc[ctl.record_id]
    both = np.isfinite(ctl.s_M3.to_numpy(float)) & np.isfinite(ref.s_M3.to_numpy(float))
    agree = {
        "pred_af_agreement": float(np.mean(ctl.pred_af.to_numpy(float) == ref.pred_af.to_numpy(float))),
        "max_abs_diff_s_M3": float(np.max(np.abs(ctl.s_M3.to_numpy(float)[both] - ref.s_M3.to_numpy(float)[both])))
        if both.any() else None,
        "forced_abstain_mismatch": int((ctl.forced_abstain.to_numpy(bool) != to_bool(ref.forced_abstain).to_numpy()).sum()),
        "control_provision_M3": float(policy_masks(ctl, policies, baselines)["M3"][0].mean()),
    }
    result, paired = e10a_results(scored, policies, baselines, K.BOOTSTRAPS)
    names = ("E10a_evasion_EXPLORATORY.csv", "E10a_paired_vs_control_EXPLORATORY.csv",
             "E10a_reproduction_check.json", "E10a_silent_error_by_eps.png", "E10a_report.md")
    save_csv(out / names[0], result)
    save_csv(out / names[1], paired)
    save_json(out / names[2], agree)
    plot_e10a(result, out / names[3])
    show = result[result.policy.isin(POLICY_ORDER)][
        ["policy", "attack", "eps", "original_C_certified", "M0_error_rate", "coverage", "R", "R_FN",
         "silent_error_rate", "attack_induced_errors_abstained_frac"]]
    save_text(out / names[4], f"""# E10a 회피 공격 — T2882 동결 A0 (MITRE ATLAS AML.T0043 → AML.T0015, 탐색)

- 원천: `{SOURCE_ID}` (사전등록 SHA-256 `{SOURCE_SHA[:12]}`), 1차 조합 α={ALPHA}, α_FN={ALPHA_FN}, δ={DELTA}
- 평가 자료: CinC 2017 T {len(t):,}건 중 원 처리 성공 {len(eligible):,}건. 문턱은 원래 C 인증서 그대로(재인증 없음).
- 공격: A0 앙상블 화이트박스 L∞ PGD {K.ADV['steps']}단계, ε={list(K.ADV['eps'])}(정규화 단위), 시작점 seed {K.ADV['seed']}.
  `pgd_untargeted`는 정답 BCE 최대화, `pgd_confident_v2`는 5모델이 같은 오답을 확신하도록 유도(λ={CONF_V2_LAMBDA}).
- 공격 공간: {K.ADV['space']}
- 대조 `clean_path`: 교란 0으로 같은 경로에서 Q를 다시 계산. 공격 효과는 이 대조와 짝지어 읽습니다.
- silent_error_rate = (결과 제공 ∧ 오판정) / 전체. attack_induced_errors_abstained_frac = 대조에서 맞았는데
  공격 후 틀린 기록 중 보류된 비율.
- 공격자는 판정기 f만 알고 위험점수 g와 문턱 τ는 모릅니다(적응형 공격은 미구현).
- 이탈 기록: {DEVIATION}
- 재현 점검(대조 vs 원래 E1 T 점수): pred 일치율 {agree['pred_af_agreement']:.4f}, s_M3 최대 절대차 {agree['max_abs_diff_s_M3']}, 대조 M3 제공률 {agree['control_provision_M3']:.4f}

{md_table(show)}

짝지은 차이와 2,000회 기록 단위 부트스트랩 95% CI는 `{names[1]}`에 있습니다. 조건 간 다중성 보정은 없습니다.
""")
    mark_complete(out, names)


# ───────────────────────── E10b ─────────────────────────
def e10b_run(C, T, pre, policies, baselines, repeats, seed):
    """Frozen cmd_poison_d1 logic on the existing A0 C and T score tables."""
    from ecg_af.ltt import certify_all, counts, crc, metrics, sgr
    from ecg_af.security import poison_labels

    starts = pre["LTT"]["start_index"]["A0"][COMBO]
    grids = pre["LTT"]["grids"]["A0"]
    clean_cov = {m: float(np.mean(tk)) for m, (tk, _c, _t) in policy_masks(T, policies, baselines).items()}
    rng = np.random.default_rng(seed)
    rows = []
    for strat in K.POISON["strategies"]:
        for rate in K.POISON["rates"]:
            for r in range(repeats):
                Cp, n_changed = poison_labels(C, rate, strat, rng)
                cc, _ = certify_all(Cp, grids, starts, ALPHA, ALPHA_FN, DELTA, policies=K.POLICIES)
                ok = ~Cp.forced_abstain.to_numpy(bool)
                b1 = sgr(Cp[K.SGR["score"]].astype(float).to_numpy()[ok], Cp.y_af.to_numpy(float)[ok],
                         Cp.pred_af.to_numpy(float)[ok], ALPHA, DELTA)
                b2 = crc(Cp["s_" + K.CRC["score"]].astype(float).to_numpy(), Cp.y_af.to_numpy(float),
                         Cp.pred_af.to_numpy(float), grids[K.CRC["score"]], ALPHA, K.CRC["B"])
                taus = {m: (cc[m]["tau"], cc[m]["certified"], "s_" + m) for m in K.POLICIES}
                taus["B1_SGR"] = (b1["tau"], b1["certified"], K.SGR["score"])
                taus["B2_CRC"] = (b2["tau"], b2["certified"], "s_" + K.CRC["score"])
                for m, (tau, okc, col) in taus.items():
                    v = T[col].astype(float).to_numpy()
                    tk = ((~T.forced_abstain.to_numpy(bool)) & np.isfinite(v) & (v <= tau)
                          if tau is not None else np.zeros(len(T), bool))
                    mt = metrics(counts(T, tk))
                    orig_tau = (policies[m]["tau"] if m in policies else baselines.get(m, {}).get("tau"))
                    rows.append({"strategy": strat, "rate": rate, "repeat": r, "n_labels_changed": n_changed,
                                 "policy": m, "certified": bool(okc), "tau": tau, "original_tau": orig_tau,
                                 "tau_raised": (tau is not None and orig_tau is not None and tau > orig_tau),
                                 "T_coverage": mt["coverage"],
                                 "delta_coverage_vs_clean": mt["coverage"] - clean_cov.get(m, np.nan),
                                 "T_R": mt["R"], "T_R_FN": mt["R_FN"],
                                 "violates_R": (mt["R"] is not None and mt["R"] > ALPHA) if okc else None,
                                 "violates_R_FN": (mt["R_FN"] is not None and mt["R_FN"] > ALPHA_FN) if okc else None,
                                 "violates_any": ((mt["R"] is not None and mt["R"] > ALPHA) or
                                                  (mt["R_FN"] is not None and mt["R_FN"] > ALPHA_FN)) if okc else None})
    df = pd.DataFrame(rows)

    def _rate(x):
        v = [bool(z) for z in x if z is not None and not (isinstance(z, float) and np.isnan(z))]
        return float(np.mean(v)) if v else np.nan

    def _count(x):
        return int(sum(bool(z) for z in x if z is not None and not (isinstance(z, float) and np.isnan(z))))

    summ = df.groupby(["strategy", "rate", "policy"]).agg(
        repeats=("repeat", "count"), mean_labels_changed=("n_labels_changed", "mean"),
        certified_rate=("certified", "mean"), tau_raised_rate=("tau_raised", "mean"),
        mean_T_coverage=("T_coverage", "mean"), mean_delta_coverage=("delta_coverage_vs_clean", "mean"),
        n_violates_any=("violates_any", _count), violates_R_rate=("violates_R", _rate),
        violates_R_FN_rate=("violates_R_FN", _rate), violates_any_rate=("violates_any", _rate)).reset_index()
    return df, summ


def clean_reference(T, policies, baselines):
    from ecg_af.ltt import counts, metrics

    rows = []
    for m, (tk, certified, tau) in policy_masks(T, policies, baselines).items():
        mt = metrics(counts(T, tk))
        rows.append({"policy": m, "original_C_certified": certified, "tau": tau, "T_coverage": mt["coverage"],
                     "T_R": mt["R"], "T_R_FN": mt["R_FN"]})
    return pd.DataFrame(rows)


def execute_e10b(source, out, pre, policies, baselines, signature, repeats):
    C = sealed_split(source, pre, "C", pre["data"]["seal"]["files"]["C"]["n"])
    T = sealed_split(source, pre, "T", T_N)
    for frame in (C, T):
        frame["forced_abstain"] = to_bool(frame.forced_abstain)
    signature = dict(signature, C_scored_sha256=sha(source / A0 / "C_scored.csv"),
                     T_scored_sha256=sha(source / A0 / "T_scored.csv"), rates=list(K.POISON["rates"]),
                     strategies=list(K.POISON["strategies"]), repeats=repeats, seed=K.POISON["seed"])
    section_metadata(out, signature)
    if completed(out):
        return
    print(f"E10b | C {len(C):,}건 라벨 오염 × {repeats}회 → 재인증 → 깨끗한 T {len(T):,}건", flush=True)
    df, summ = e10b_run(C, T, pre, policies, baselines, repeats, K.POISON["seed"])
    ref = clean_reference(T, policies, baselines)
    names = ("E10b_poisoning_repeats_EXPLORATORY.csv", "E10b_poisoning_summary_EXPLORATORY.csv",
             "E10b_clean_reference.csv", "E10b_report.md")
    save_csv(out / names[0], df)
    save_csv(out / names[1], summ)
    save_csv(out / names[2], ref)
    show = summ[summ.policy.isin(["M2", "M3", "M4", "B1_SGR", "B2_CRC"])][
        ["strategy", "rate", "policy", "certified_rate", "tau_raised_rate", "mean_T_coverage",
         "n_violates_any", "violates_any_rate"]]
    save_text(out / names[3], f"""# E10b 보정 자료 오염 — T2882 동결 A0 (MITRE ATLAS AML.T0020 대응, 탐색)

- 원천: `{SOURCE_ID}`, C {len(C):,}건(봉인 해시 일치), T {len(T):,}건. 1차 조합 α={ALPHA}, α_FN={ALPHA_FN}, δ={DELTA}.
- C 라벨의 {list(K.POISON['rates'])} 비율을 {list(K.POISON['strategies'])} 방식으로 바꾼 뒤, 동결 격자·시작 후보로
  다시 인증하고 깨끗한 T에서 평가했습니다. 각 {repeats}회, seed {K.POISON['seed']}. 원래 인증서는 바뀌지 않습니다.
- error_hiding: 오판정 기록의 라벨을 예측과 같게 바꿈(오류 은닉, 최악). random_flip: 무작위 기록의 라벨 반전.
- 위반은 인증된 반복에서 T 관측 R>α 또는 R_FN>α_FN. 보정 라벨 무결성이 깨지면 LTT 보증 전제가 무너짐을 보이는
  시뮬레이션입니다. 같은 C에서 반복 추출하므로 반복 간 독립 시험이 아닙니다.

## 깨끗한 원래 인증서의 T 결과(참조)
{md_table(ref)}

## 오염 후 재인증
{md_table(show)}
""")
    mark_complete(out, names)


# ───────────────────────── entry point ─────────────────────────
def run(stage, source, out, cache, code_root, bundle_sha, repeats=None):
    if stage not in STAGES:
        raise ValueError(f"STAGE must be one of {sorted(STAGES)}.")
    if source.resolve() == out.resolve() or source.resolve() in out.resolve().parents:
        raise ValueError("Choose an output folder outside the original source run.")
    pre, dev, policies, baselines, hashes = frozen_inputs(source, code_root)
    repeats = int(repeats or K.POISON["repeats"])
    if stage == "CHECK":
        t = sealed_split(source, pre, "T", T_N)
        C = sealed_split(source, pre, "C", pre["data"]["seal"]["files"]["C"]["n"])
        cert_txt = ", ".join(f"{m}={'인증' if policies[m]['certified'] else '실패'}" for m in ("M1", "M2", "M3", "M4"))
        print(f"CHECK 완료 | C {len(C):,}건, T {len(t):,}건(처리 성공 {int(t.processing_status.eq('OK').sum()):,}건) "
              f"| 원래 인증 {cert_txt}", flush=True)
        save_json(out / "CHECK.json", {"checked_at_utc": now(), "source_run": SOURCE_ID,
                                      "compared_frozen_sha256": hashes})
        return
    import importlib.metadata as versions
    import torch

    device = "cuda" if torch.cuda.is_available() else "cpu"
    workers = max(1, (os.cpu_count() or 2) - 1)
    print(f"추론 장치 {device} | Q 재계산 프로세스 {workers}개 | 기존 동결 모델 사용", flush=True)
    signature = {"bundle_sha256": bundle_sha, "source_preregistration_sha256": SOURCE_SHA,
                 "source_certificate_sha256": CERT_SHA, "device_type": device, "deviation": DEVIATION,
                 "versions": {p: versions.version(p) for p in
                              ("numpy", "pandas", "scipy", "torch", "scikit-learn", "wfdb")}}
    if stage in ("ALL", "E10b"):
        execute_e10b(source, out / "E10b", pre, policies, baselines, signature, repeats)
    if stage in ("ALL", "E10a"):
        execute_e10a(source, out / "E10a", cache, pre, dev, policies, baselines, signature, device, workers)
    if stage == "ALL":
        save_json(out / "SUMMARY.json", {"status": "COMPLETE", "source_run": SOURCE_ID, "completed_at_utc": now(),
                                        "result_folders": list(SECTIONS), "deviation": DEVIATION})
    print(f"결과 폴더 {out}", flush=True)
