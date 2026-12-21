#!/usr/bin/env python3
"""Reproducción del episodio de concurrencia del tier soberano (artefacto M1).

Objetivo (NO es "recuperar el 62,5 %"): persistir un artefacto del comportamiento
PARALELO de deepseek-v4-flash sobre los 32 contratos de SmartBugs, para distinguir
entre tres causas de "0 hallazgos" bajo 3 workers:
  - HTTP 429 (rate-limit explícito),
  - HTTP 200 con contenido VACÍO (el fallo que motivó el protocolo serial),
  - HTTP 200 con contenido pero sin hallazgos (miss real de detección).

Protocolo = PRIMER INTENTO original (no el arreglo): 3 workers, SIN throttle,
SIN reintento ante respuesta vacía, timeout 180 s. Aditivo y fechado.

La clave NUNCA está en este archivo: se toma del entorno (source .env).
Ejecutar:  source .env && python3 -I benchmarks/sovereignty_parallel_repro.py

Variables de entorno esperadas (las exporta tu .env):
  OPENAI_API_KEY     -> tu clave de Huawei MaaS
  OPENAI_BASE_URL    -> https://api-ap-southeast-1.modelarts-maas.com/v1  (o la que uses)
  (acepta como alias HUAWEI_API_KEY / HUAWEI_BASE_URL / MAAS_API_KEY / MAAS_BASE_URL)
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, wait
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SERIAL = ROOT / "benchmarks/results/sovereignty_bench_smartbugs32_20261025.json"
DATASET = ROOT / "benchmarks/datasets/smartbugs-curated/dataset"
MODEL = os.environ.get("REPRO_MODEL", "deepseek-v4-flash")
WORKERS = int(os.environ.get("REPRO_WORKERS", "3"))
TIMEOUT_S = int(os.environ.get("REPRO_TIMEOUT_S", "180"))
# Slicing aditivo (sandbox con límite de 300 s por proceso): con OFFSET=0 y LIMIT=0
# el protocolo es idéntico al original (los 32 contratos, una sola pasada).
OFFSET = int(os.environ.get("REPRO_OFFSET", "0"))
LIMIT = int(os.environ.get("REPRO_LIMIT", "0"))  # 0 = todos desde OFFSET
# Timeout propio del probe crudo (default = TIMEOUT_S). Acotarlo evita que un
# contrato problemático duplique la espera tras un future-timeout.
PROBE_TIMEOUT_S = int(os.environ.get("REPRO_PROBE_TIMEOUT_S", str(TIMEOUT_S)))
DEFAULT_ENDPOINT = "https://api-ap-southeast-1.modelarts-maas.com/v1"

STAMP = datetime.now(timezone.utc).strftime("%Y%m%d")
OUT_JSON = ROOT / f"benchmarks/results/sovereignty_parallel_v4flash_3w_{STAMP}.json"
RAW_DIR = ROOT / f"benchmarks/results/sovereignty_parallel_raw_{STAMP}"


def env_any(*names: str) -> str | None:
    for n in names:
        v = os.environ.get(n)
        if v:
            return v
    return None


def git_commit() -> str:
    try:
        return subprocess.check_output(
            ["git", "-C", str(ROOT), "rev-parse", "--short", "HEAD"],
            text=True, stderr=subprocess.DEVNULL,
        ).strip()
    except Exception:
        return "unknown"


def load_corpus() -> list[dict]:
    """32 contratos (file+category) extraídos del artefacto serial (deepseek-v4-flash)."""
    d = json.loads(SERIAL.read_text())
    corpus = []
    for r in d["runs"]:
        if r.get("model") == "deepseek-v4-flash":
            corpus.append({"file": r["file"], "category": r["category"]})
    # ruta real del .sol
    for c in corpus:
        c["path"] = str(DATASET / c["category"] / c["file"])
    missing = [c["file"] for c in corpus if not Path(c["path"]).exists()]
    if missing:
        sys.exit(f"Faltan {len(missing)} .sol en {DATASET}: {missing[:3]}...")
    return corpus


def scan_one(contract: dict) -> dict:
    """Escanea un contrato con el adapter (provider=openai, endpoint soberano)."""
    from miesc.adapters.frontier_llm_adapter import FrontierLLMAdapter
    t0 = time.time()
    rec = {"file": contract["file"], "category": contract["category"],
           "ok": False, "seconds": None, "n_findings": None, "error": None}
    try:
        adapter = FrontierLLMAdapter(provider="openai", model=MODEL)
        res = adapter.analyze(contract["path"])
        rec["n_findings"] = len(res.get("findings", []))
        rec["ok"] = True
    except Exception as e:  # noqa: BLE001 — queremos registrar el tipo de fallo
        rec["error"] = f"{type(e).__name__}: {e}"[:300]
    rec["seconds"] = round(time.time() - t0, 1)
    return rec


def raw_probe(contract: dict, base_url: str, api_key: str) -> dict:
    """Prueba cruda directa: clasifica 429 / 200-vacío / 200-con-contenido."""
    source = Path(contract["path"]).read_text(errors="replace")
    body = json.dumps({
        "model": MODEL,
        "messages": [
            {"role": "system", "content": "You are a smart-contract security auditor. "
             "Report HIGH/CRITICAL vulnerabilities as JSON."},
            {"role": "user", "content": "Audit this contract and list vulnerabilities:\n\n" + source},
        ],
        "temperature": 0,
        "max_tokens": 4096,
    }).encode()
    url = base_url.rstrip("/") + "/chat/completions"
    req = urllib.request.Request(url, data=body, method="POST", headers={
        "Content-Type": "application/json",
        "Authorization": f"Bearer {api_key}",
    })
    out = {"status": None, "classification": None, "content_len": None}
    try:
        with urllib.request.urlopen(req, timeout=PROBE_TIMEOUT_S) as resp:
            out["status"] = resp.status
            data = json.loads(resp.read().decode(errors="replace"))
        content = (data.get("choices", [{}])[0].get("message", {}) or {}).get("content", "")
        out["content_len"] = len(content or "")
        out["classification"] = "200-empty" if not (content or "").strip() else "200-content"
        (RAW_DIR / f"{contract['file']}.json").write_text(
            json.dumps(data, ensure_ascii=False, indent=1))
    except urllib.error.HTTPError as e:
        out["status"] = e.code
        out["classification"] = "429-rate-limit" if e.code == 429 else f"http-{e.code}"
        (RAW_DIR / f"{contract['file']}.err.txt").write_text(f"{e.code}\n{e.read()[:2000]}")
    except Exception as e:  # noqa: BLE001
        out["classification"] = f"error:{type(e).__name__}"
    return out


def preflight(base_url: str, api_key: str) -> tuple[int | None, str]:
    """Una llamada mínima para verificar auth ANTES de correr los 32."""
    body = json.dumps({"model": MODEL, "messages": [{"role": "user", "content": "ping"}],
                       "max_tokens": 1}).encode()
    req = urllib.request.Request(
        base_url.rstrip("/") + "/chat/completions", data=body, method="POST",
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {api_key}"})
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status, ""
    except urllib.error.HTTPError as e:
        return e.code, e.read()[:200].decode(errors="replace")
    except Exception as e:  # noqa: BLE001
        return None, f"{type(e).__name__}: {e}"


def main() -> None:
    # Clave soberana PRIMERO; OPENAI_API_KEY queda de último para no chocar con apik.sh
    api_key = env_any("MIESC_SOVEREIGN_API_KEY", "HUAWEI_API_KEY", "MAAS_API_KEY", "OPENAI_API_KEY")
    base_url = env_any("OPENAI_BASE_URL", "HUAWEI_BASE_URL", "MAAS_BASE_URL") or DEFAULT_ENDPOINT
    if not api_key:
        sys.exit("No encontré la clave. Exportá la de Huawei MaaS: export HUAWEI_API_KEY=...")
    # el entorno que verá el adapter
    os.environ["OPENAI_API_KEY"] = api_key
    os.environ["OPENAI_BASE_URL"] = base_url
    os.environ["MIESC_FRONTIER_NO_FALLBACK"] = "1"   # jamás caer a propietario
    os.environ["MIESC_LLM_MAX_RETRIES"] = "0"         # primer intento, sin enmascarar 429

    masked = api_key[:4] + "…" + api_key[-2:]
    print(f"Endpoint: {base_url} | modelo: {MODEL} | workers: {WORKERS} | key: {masked}")
    if api_key.startswith("sk-") and "modelarts" in base_url:
        print("⚠️  La clave empieza con 'sk-' (parece de OpenAI) contra un endpoint Huawei MaaS: "
              "casi seguro es la clave equivocada.")
    print("Preflight de autenticación…")
    status, snip = preflight(base_url, api_key)
    if status is None or status >= 400:
        hint = ""
        if status in (401, 403):
            hint = "La clave no sirve para este endpoint (export HUAWEI_API_KEY=...). "
        elif status == 404:
            hint = (f"El modelo '{MODEL}' es inválido en este endpoint. Listá los disponibles con "
                    f"GET {base_url}/models y reintentá con REPRO_MODEL=<nombre-exacto>. ")
        sys.exit(f"Preflight FALLÓ (HTTP {status}): {snip}\n{hint}No se escribió ningún artefacto.")
    print(f"Preflight OK (HTTP {status}). Arrancando…")
    RAW_DIR.mkdir(parents=True, exist_ok=True)
    corpus_full = load_corpus()
    corpus = corpus_full[OFFSET: OFFSET + LIMIT if LIMIT else None]
    print(f"Corpus: {len(corpus)} contratos (de {len(corpus_full)}, offset {OFFSET}). "
          "Corriendo EN PARALELO (sin throttle)…")

    runs: list[dict] = []
    # Sin `with`: si un hilo queda colgado a nivel socket, el executor NO espera
    # al salir; el contrato se marca future-timeout y el artefacto se escribe igual.
    ex = ThreadPoolExecutor(max_workers=WORKERS)
    futs = {ex.submit(scan_one, c): c for c in corpus}
    done, not_done = wait(futs, timeout=TIMEOUT_S + 30)
    for fut in done:
        c = futs[fut]
        try:
            rec = fut.result()
        except Exception as e:  # noqa: BLE001
            rec = {"file": c["file"], "category": c["category"], "ok": False,
                   "seconds": None, "n_findings": None,
                   "error": f"worker-error:{type(e).__name__}: {e}"[:300]}
        runs.append(rec)
    for fut in not_done:
        c = futs[fut]
        fut.cancel()
        runs.append({"file": c["file"], "category": c["category"], "ok": False,
                     "seconds": TIMEOUT_S + 30, "n_findings": None,
                     "error": "future-timeout:TimeoutError"})
    ex.shutdown(wait=False, cancel_futures=True)
    for i, rec in enumerate(runs, 1):
        tag = rec.get("error") or f"{rec['n_findings']} hallazgos"
        print(f"  [{i:2d}/{len(corpus)}] {rec['file'][:14]}… {rec['seconds']}s · {tag}")

    # Probe crudo SOLO sobre los que dieron 0 hallazgos o error (la causa que importa)
    print("\nProbe crudo sobre contratos con 0 hallazgos o error…")
    by_file = {c["file"]: c for c in corpus}
    for rec in runs:
        if rec.get("error") or rec.get("n_findings") in (0, None):
            rec["raw_probe"] = raw_probe(by_file[rec["file"]], base_url, api_key)
            print(f"  {rec['file'][:14]}… → {rec['raw_probe']['classification']}")

    # Resumen
    n = len(runs)
    with_find = sum(1 for r in runs if (r.get("n_findings") or 0) > 0)
    empties = sum(1 for r in runs if (r.get("raw_probe") or {}).get("classification") == "200-empty")
    rl = sum(1 for r in runs if (r.get("raw_probe") or {}).get("classification") == "429-rate-limit")
    out = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "purpose": "Reproducir el episodio de concurrencia (M1): parallel deepseek-v4-flash",
        "engine_commit": git_commit(),
        "endpoint_host": base_url,
        "model": MODEL,
        "workers": WORKERS,
        "throttle_s": 0,
        "empty_retry": False,
        "max_retries": 0,
        "timeout_s": TIMEOUT_S,
        "matcher": "NO SE APLICA el matcher original (perdido); se reporta n_findings crudo "
                   "y la clasificación cruda 429 / 200-empty / 200-content. 'recall proxy' = "
                   "contratos con >=1 hallazgo / total (SOLO indicativo, no comparable con el serial).",
        "summary": {
            "contracts": n,
            "with_findings": with_find,
            "recall_proxy": f"{with_find}/{n}",
            "raw_200_empty": empties,
            "raw_429_rate_limit": rl,
        },
        "slice": {"offset": OFFSET, "limit": LIMIT, "corpus_total": len(corpus_full)},
        "runs": runs,
    }
    out_path = OUT_JSON
    if LIMIT or OFFSET:
        out_path = OUT_JSON.with_name(
            OUT_JSON.stem + f"_o{OFFSET}_l{LIMIT or (len(corpus_full) - OFFSET)}" + OUT_JSON.suffix)
    out_path.write_text(json.dumps(out, ensure_ascii=False, indent=1))
    print("\n=== RESUMEN ===")
    print(json.dumps(out["summary"], ensure_ascii=False, indent=1))
    print(f"\nArtefacto:  {out_path}")
    print(f"Crudas:     {RAW_DIR}/")
    print("\nLeé el resumen: si hay 200-empty o 429, el episodio queda respaldado con artefacto.")
    print("Si todo dio hallazgos (sin vacíos), el paralelo salió limpio: se reencuadra el episodio.")
    # El artefacto ya quedó escrito en disco. Si quedó algún hilo colgado a nivel
    # socket (future-timeout), shutdown(wait=False) no lo espera y podría retener el
    # proceso: SOLO en ese caso forzamos la salida dura. Si todos los futures
    # terminaron, salimos limpio (corre atexit y los flush normales del intérprete).
    sys.stdout.flush()
    sys.stderr.flush()
    if not_done:
        os._exit(0)


if __name__ == "__main__":
    main()
