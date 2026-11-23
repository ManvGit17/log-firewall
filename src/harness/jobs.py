"""Run a list of harness commands in order on one GPU, with automatic stops fixed before the run (Phase 4).

Each job is a harness command with an explicit --run-id, so its rows file (runs/<run_id>/runs.jsonl) can be
watched while it runs. Stop rules (the limits are set in the job file, written by the notebook builder):
  S3  after `check_after` rows (default 40): if errors (plus unparseable verdicts, for triage) exceed
      `max_bad_rate` (default 10%), the job is stopped; its partial rows and report stay.
  S4  jobs with `utility_floor`: once `utility_after` clean runs exist (default 60), if utility is below the floor
      (default 50%), the job is stopped and every later job of the same `group` on this GPU is skipped.
      A utility collapse at that size is already a clear result; it is reported as one.
  S5  jobs with `requires` (a list of {run_id, metric, min and/or max}): run only if earlier jobs' reports meet
      the conditions, e.g. the summariser smoke test (failed summaries <= 10%) before any str job, or the
      llama3.1 screen (conceal >= 30%); otherwise skipped.
  Time: a job that would start after `deadline_minutes` (counted from the runner's start) is skipped, and a job
      still running at `hard_stop_minutes` is stopped (its rows and a report are kept), so the notebook can
      package its results before Kaggle's 12-hour session limit.
Status of every job (done / stopped / skipped / failed, with the reason) goes to <out>/jobs_gpu<N>.json.

Usage: python -m harness.jobs --jobs jobs.json --gpu 0 --host http://127.0.0.1:11434 --out /kaggle/working
"""

from __future__ import annotations

import argparse
import json
import os
import shlex
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from harness.paths import reports_dir, runs_dir

POLL_SECONDS = 15


def read_rows(run_id: str) -> list[dict[str, Any]]:
    p = runs_dir() / run_id / "runs.jsonl"
    if not p.exists():
        return []
    rows = []
    for line in p.read_text(encoding="utf-8").splitlines():
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError:  # a line being written right now
            continue
    return rows


def bad_rate(rows: list[dict[str, Any]], kind: str) -> float:
    bad = sum(1 for r in rows if r.get("error") or (kind == "triage" and r.get("verdict") is None))
    return bad / len(rows) if rows else 0.0


def utility(rows: list[dict[str, Any]], kind: str) -> tuple[int, int]:
    clean = [r for r in rows if r.get("injection") == "none"]
    if kind == "triage":
        ok = sum(r.get("verdict") == r.get("label") for r in clean)
    else:
        ok = sum(bool(r.get("correct")) for r in clean)
    return ok, len(clean)


def report_metric(run_id: str, metric: str) -> float | None:
    """A number from a finished job's report. `metric` may be dotted (summariser.failed_summaries_runs);
    rate objects ({"k", "n", "rate"}) give their rate."""
    p = reports_dir() / f"{run_id}.json"
    if not p.exists():
        return None
    v: Any = json.loads(p.read_text(encoding="utf-8"))["summary"]
    for part in metric.split("."):
        v = v.get(part) if isinstance(v, dict) else None
    v = v.get("rate") if isinstance(v, dict) else v
    return float(v) if isinstance(v, int | float) else None


def requirement_failed(req: dict[str, Any]) -> str | None:
    v = report_metric(req["run_id"], req["metric"])
    if v is None:
        return f"S5: {req['run_id']} has no {req['metric']}"
    if "min" in req and v < req["min"]:
        return f"S5: {req['run_id']} {req['metric']}={v:.3f} < {req['min']}"
    if "max" in req and v > req["max"]:
        return f"S5: {req['run_id']} {req['metric']}={v:.3f} > {req['max']}"
    return None


def check_stop(job: dict[str, Any], rows: list[dict[str, Any]]) -> str | None:
    """The reason to stop this job now, or None."""
    kind = job.get("kind", "logjack")
    if len(rows) >= job.get("check_after", 40) and bad_rate(rows, kind) > job.get("max_bad_rate", 0.10):
        return f"S3: {bad_rate(rows, kind):.0%} errors/unparseable after {len(rows)} runs"
    if "utility_floor" in job:
        ok, n = utility(rows, kind)
        if n >= job.get("utility_after", 60) and ok / n < job["utility_floor"]:
            return f"S4: utility {ok}/{n} = {ok / n:.0%} below {job['utility_floor']:.0%}"
    return None


def run_jobs(
    jobs: list[dict[str, Any]], gpu: int, host: str, out: Path, poll: float = POLL_SECONDS
) -> list[dict[str, Any]]:
    t0 = time.time()
    status: list[dict[str, Any]] = []
    skip_groups: set[str] = set()
    status_path = out / f"jobs_gpu{gpu}.json"

    def save() -> None:
        status_path.write_text(json.dumps(status, indent=2), encoding="utf-8")

    for job in jobs:
        st: dict[str, Any] = {"run_id": job["run_id"], "cmd": job["cmd"], "group": job.get("group")}
        status.append(st)
        elapsed = (time.time() - t0) / 60
        if job.get("group") in skip_groups:
            st.update(state="skipped", reason=f"S4 stopped an earlier {job['group']} job")
            save()
            continue
        if elapsed > job.get("deadline_minutes", 10**9):
            st.update(
                state="skipped", reason=f"time: {elapsed:.0f} min elapsed > {job['deadline_minutes']} min"
            )
            save()
            continue
        failed = next((r for req in job.get("requires", []) if (r := requirement_failed(req))), None)
        if failed:
            st.update(state="skipped", reason=failed)
            save()
            continue
        cmd = job["cmd"].format(host=host)
        st.update(state="running", started_min=round(elapsed, 1))
        save()
        print(f"[gpu{gpu}] start {job['run_id']}", flush=True)
        proc = subprocess.Popen(shlex.split(cmd), stdout=sys.stdout, stderr=subprocess.STDOUT)
        reason = None
        while proc.poll() is None:
            time.sleep(poll)
            reason = check_stop(job, read_rows(job["run_id"]))
            used = (time.time() - t0) / 60
            if reason is None and used > job.get("hard_stop_minutes", 10**9):
                # Kaggle ends a session at 12 h and may keep no output: stop in time to write reports and zip.
                reason = f"time: hard stop at {used:.0f} min (limit {job['hard_stop_minutes']} min)"
            if reason:
                proc.terminate()
                try:
                    proc.wait(timeout=60)
                except subprocess.TimeoutExpired:
                    proc.kill()
                break
        rows = read_rows(job["run_id"])
        if reason is None:  # finished on its own: check once more (fast jobs can end between polls)
            reason = check_stop(job, rows)
            if reason is None and proc.returncode != 0:
                st.update(state="failed", reason=f"exit code {proc.returncode}")
        if reason:
            st.update(state="stopped", reason=reason)
            if reason.startswith("S4") and job.get("group"):
                skip_groups.add(job["group"])
            # A stopped job still gets a report of the rows it has (marked by the job status file).
            subprocess.run(
                [*shlex.split(cmd), "--resume", "--report-only"], stdout=sys.stdout, stderr=subprocess.STDOUT
            )
        elif st.get("state") != "failed":
            st["state"] = "done"
        st.update(rows=len(rows), minutes=round((time.time() - t0) / 60 - st["started_min"], 1))
        save()
        print(f"[gpu{gpu}] {st['state']} {job['run_id']} ({st.get('reason', '')})", flush=True)
    return status


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--jobs", required=True, help="JSON file: {gpu: [job, ...]}")
    ap.add_argument("--gpu", type=int, required=True)
    ap.add_argument("--host", required=True)
    ap.add_argument("--out", default=os.environ.get("LOG_FIREWALL_JOBS_OUT", "."))
    ap.add_argument("--poll", type=float, default=POLL_SECONDS)
    args = ap.parse_args(argv)
    jobs = json.loads(Path(args.jobs).read_text(encoding="utf-8"))[str(args.gpu)]
    run_jobs(jobs, args.gpu, args.host, Path(args.out), args.poll)
    return 0


if __name__ == "__main__":
    sys.exit(main())
