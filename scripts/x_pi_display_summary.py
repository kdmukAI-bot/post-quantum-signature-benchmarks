#!/usr/bin/env python3
"""
Speed exploration, display on: summarize the results of x_pi_display_queue.py. Pools the
signing jobs of each thread count and display condition (mean wall time per signature,
its sd, and the spread of the job means), checks every row against the host reference as
x_pi_summary.py does (same out_sha256 for the same op and run, and verified=1), and adds
the frames drawn and the display process's CPU share from display_jobs.csv. For jobs on
the GPU build (PQB_X_GPU_STATS=1), it counts the signatures whose GPU path finished
("ok" at the end of each x_gpu line in the job's .err file, no fallback to the ARM) and
averages when the GPU was done and how long the ARM waited for it.

Usage: x_pi_display_summary.py REFERENCE_CSV RESULTS_DIR [LABEL_FILTER]
"""
import csv
import os
import re
import statistics
import sys
from collections import defaultdict


def load(path):
    with open(path, newline="") as f:
        return [r for r in csv.DictReader(f) if r.get("op")]


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        return 2
    ref = {}
    for r in load(sys.argv[1]):
        ref.setdefault((r["op"], int(r["run"])), r["out_sha256"])
    res = sys.argv[2]
    filt = sys.argv[3] if len(sys.argv) > 3 else ""
    groups = defaultdict(list)
    status = 0
    jobs = []
    for name in ("display_jobs.csv", "display_jobs2.csv"):
        if os.path.exists(os.path.join(res, name)):
            jobs += load(os.path.join(res, name))
    for job in jobs:
        if job["op"] == "sleep" or not job["csv"] or job["status"] != "ok":
            continue
        rows = load(os.path.join(res, job["csv"]))
        if filt and filt not in rows[0]["build"]:
            continue
        groups[(job["build"], int(job["threads"]), job["display"])].append((job, rows))

    def order(key):
        build, threads, display = key
        rank = {"none": 0, "still": 1}.get(display, 2)
        period = int(display.split(":")[1]) if ":" in display else 0
        return (build, threads, rank, -period)

    last_build = None
    for key in sorted(groups, key=order):
        if key[0] != last_build:
            last_build = key[0]
            print(f"\n{last_build}\n")
            print("| Threads | Display | Jobs | n | Mean wall | sd | Job means | Frames/s | Display CPU | Check | GPU |")
            print("|---|---|---|---|---|---|---|---|---|---|---|")
        walls, bad, fps, cpu_share, job_means = [], 0, [], [], []
        gpu_lines, gpu_ok, gpu_done, arm_wait = 0, 0, [], []
        for job, rows in groups[key]:
            err = os.path.join(res, job["csv"] + ".err")
            if os.path.exists(err):
                for line in open(err):
                    if line.startswith("x_gpu: ARM"):
                        gpu_lines += 1
                        gpu_ok += line.rstrip().endswith(" ok")
                        m = re.search(r"GPU done ([0-9.]+) ms", line)
                        gpu_done += [float(m.group(1))] if m else []
                        m = re.search(r"ARM waited ([0-9.]+) ms", line)
                        arm_wait += [float(m.group(1))] if m else []
            w = [float(r["wall_s"]) for r in rows]
            walls += w
            job_means.append(statistics.mean(w))
            for r in rows:
                k = (r["op"], int(r["run"]))
                if k not in ref or ref[k] != r["out_sha256"] or r["verified"] != "1":
                    bad += 1
            if job["fps"]:
                fps.append(float(job["fps"]))
                cpu = float(job["disp_cpu_user_s"]) + float(job["disp_cpu_sys_s"])
                cpu_share.append(cpu / float(job["seconds"]))
        sd = statistics.stdev(walls) if len(walls) > 1 else 0.0
        spread = (f"{min(job_means):.4f} to {max(job_means):.4f}" if len(job_means) > 1
                  else f"{job_means[0]:.4f}")
        fps_s = f"{min(fps):.2f} to {max(fps):.2f}" if fps else ""
        cpu_s = f"{100 * statistics.mean(cpu_share):.1f}%" if cpu_share else ""
        check = "all match" if not bad else f"{bad} MISMATCH"
        status |= bool(bad)
        gpu = ""
        if gpu_lines:
            gpu = (f"{gpu_ok} of {gpu_lines} ok, done at {statistics.mean(gpu_done):.1f} ms, "
                   f"ARM waited {statistics.mean(arm_wait):.1f} ms")
            status |= gpu_ok != gpu_lines or gpu_lines != len(walls)
        _, threads, display = key
        print(f"| {threads} | {display} | {len(job_means)} | {len(walls)} | "
              f"{statistics.mean(walls):.4f} s | {sd:.4f} | {spread} | {fps_s} | {cpu_s} | {check} | {gpu} |")
    return status


if __name__ == "__main__":
    sys.exit(main())
