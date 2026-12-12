#!/usr/bin/env python3
"""
Speed exploration, display on: resumable run queue for the Pi Zero 2 W and the Pi Zero W
that times pq_bench signing while x_pi_display_load.py shows the loading screen with the
progress bar in a second process. Follows x_pi_queue.sh: it stops the SeedSigner app,
runs the clock check at both ends, checks the throttling flags around every job, and
starts the app again however it ends. scripts/x_pi_display.sh copies it to the board
and starts it:

    BOARD=<pi0w|pi02w> nohup python3 x_pi_display_queue.py plans/<plan> \
        >queue.out 2>&1 </dev/null &

Plan lines, fields separated by '|':
    <build dir under BIN_ROOT>|<build label>|<op>|<n>|<threads>|<display>
    [|<VAR=value ...>]
<display> is "none" or a mode of x_pi_display_load.py (still, bar:T, bar:T:R, post:T).
The optional seventh field is passed to pq_bench through its environment (for example
PQB_X_GPU_STATS=1). With <op> "sleep" no signing runs: the display runs for <n> seconds
(a frame count only).

Settings from the environment: BIN_ROOT (default bin/ beside this file), COOL_C, MAX_C,
TEMP_CMD (prints the SoC temperature; default vcgencmd measure_temp), INFO_CMD (a status
line logged before and after each job), and WATCH_S (seconds between temperature checks
during a job; 0 checks only between jobs).

Each signing job writes results/<board>-<build>-<op>-n<n>-t<threads>-<display>-<stamp>.csv
(the CSV of x_pi_queue.sh) and pq_bench's stderr beside it (.err); every job adds a row
to results/display_jobs2.csv with the frames drawn, the display process's CPU time, the
CPUs the signer's threads ran on, and the temperatures. A job is listed in
<plan>.done when it completes, and a rerun skips it. Before each job the queue waits for
the SoC to cool to COOL_C; a watcher stops the job if it passes MAX_C (with WATCH_S 0,
the queue stops before a job instead). A nonzero throttling value stops the queue.
"""
import csv
import json
import os
import re
import signal
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
BOARD = os.environ.get("BOARD") or sys.exit("BOARD=pi0w or pi02w")
BIN_ROOT = os.environ.get("BIN_ROOT", os.path.join(HERE, "bin"))
CLOCK_BIN = os.environ.get("CLOCK_BIN", "/mnt/data/pq-bench/x/bin/clock/compress_bench")
TEMP_CMD = os.environ.get("TEMP_CMD", "vcgencmd measure_temp").split()
INFO_CMD = os.environ.get("INFO_CMD", "").split()
WATCH_S = float(os.environ.get("WATCH_S", "5"))
COOL_C = float(os.environ.get("COOL_C", "50"))
COOL_MAX_WAIT_S = 600
MAX_C = float(os.environ.get("MAX_C", "75"))
RES = os.path.join(HERE, "results")
LOG = os.path.join(RES, "queue.log")
# display_jobs2.csv: display_jobs.csv's columns plus signer_cpus and dma_irqs.
JOBS = os.path.join(RES, "display_jobs2.csv")
HDR = ("board,build,op,swn,run,wall_s,cpu_s,out_bytes,out_sha256,verified,stack_peak_bytes,"
       "heap_peak_bytes,heap_min_free_bytes,grind\n")
THROTTLED = "/sys/devices/platform/soc/soc:firmware/get_throttled"
JOB_FIELDS = ["stamp", "build", "op", "n", "threads", "display", "status", "frames", "seconds",
              "fps", "disp_cpu_user_s", "disp_cpu_sys_s", "flush_ms_per_frame", "handler_s",
              "flush_s", "temp_before_c", "temp_after_c", "temp_max_c", "throttled_after",
              "load_before", "csv", "signer_cpus", "dma_irqs"]


def now():
    return time.strftime("%F %T")


def log(msg):
    with open(LOG, "a") as f:
        f.write(f"{now()} {msg}\n")


def throttle_flags():
    try:
        with open(THROTTLED) as f:
            return f.read().strip()
    except OSError:
        return ""


def temp_c():
    # Neither board's kernel has /sys/class/thermal; the firmware reports the SoC
    # temperature ("temp=45.6'C" from vcgencmd, or a bare number).
    out = subprocess.run(TEMP_CMD, capture_output=True, text=True).stdout
    return float(re.search(r"[0-9]+(\.[0-9]+)?", out).group(0))


def info():
    if not INFO_CMD:
        return ""
    return subprocess.run(INFO_CMD, capture_output=True, text=True).stdout.strip()


def loadavg():
    with open("/proc/loadavg") as f:
        return " ".join(f.read().split()[:3])


def clock(when):
    path = os.path.join(RES, "clock_checks.txt")
    if not os.path.exists(path):
        with open(path, "w") as f:
            f.write("# compress_bench columns: item,n,reps,ns_per_op_median,ns_per_op_min,"
                    "cycles_per_op_median,mhz,check\n")
    if os.access(CLOCK_BIN, os.X_OK):
        out = subprocess.run([CLOCK_BIN, "20000", "3"], capture_output=True, text=True).stdout
        res = " ".join(l for l in out.splitlines()
                       if l.startswith(("# perf", "compress", "compress_soft", "asm_blocks")))
    else:
        res = f"{CLOCK_BIN} not found"
    with open(path, "a") as f:
        f.write(f"{now()} clock check ({when}, app stopped, load {loadavg()}, "
                f"{temp_c():.1f} C): {res}| throttled={throttle_flags()}\n")


def app(action):
    out = subprocess.run(["seedsigner", action], capture_output=True, text=True)
    log(f"seedsigner {action}: {(out.stdout + out.stderr).strip()}")


def cool_down():
    t = time.monotonic()
    while temp_c() > COOL_C and time.monotonic() - t < COOL_MAX_WAIT_S:
        time.sleep(5)
    return time.monotonic() - t


def dma_irqs():
    # Interrupts counted so far on the "DMA IRQ" lines of /proc/interrupts, by CPU.
    counts = None
    with open("/proc/interrupts") as f:
        ncpu = len(f.readline().split())
        for line in f:
            if "DMA IRQ" in line:
                c = [int(x) for x in line.split()[1:1 + ncpu]]
                counts = c if counts is None else [a + b for a, b in zip(counts, c)]
    return counts or []


def task_cpus(pid):
    # The CPU each thread of pid last ran on (field 39 of /proc/<pid>/task/<tid>/stat).
    cpus = set()
    try:
        for tid in os.listdir(f"/proc/{pid}/task"):
            with open(f"/proc/{pid}/task/{tid}/stat") as f:
                cpus.add(int(f.read().rsplit(")", 1)[1].split()[36]))
    except OSError:
        pass
    return cpus


class Watcher:
    """Tracks the highest temperature during a job and kills the job past MAX_C. Also
    notes the CPUs the signer's threads were seen on."""

    def __init__(self, proc):
        self.proc = proc
        self.max_c = temp_c()
        self.cpus = set()
        self.tripped = False
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def run(self):
        if WATCH_S <= 0:
            return
        while not self.stop.wait(WATCH_S):
            self.cpus |= task_cpus(self.proc.pid)
            c = temp_c()
            self.max_c = max(self.max_c, c)
            if c > MAX_C:
                self.tripped = True
                self.proc.kill()
                return

    def done(self):
        self.stop.set()
        self.thread.join()
        return self.max_c


def start_display(mode, errf):
    disp = subprocess.Popen([sys.executable, os.path.join(HERE, "x_pi_display_load.py"), mode],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errf,
                            text=True, cwd=HERE)
    line = disp.stdout.readline().strip()
    if line != "READY":
        disp.kill()
        raise RuntimeError(f"display process did not start (got {line!r})")
    return disp


def stop_display(disp):
    disp.stdin.write("stop\n")
    disp.stdin.flush()
    stats = json.loads(disp.stdout.readline())
    try:
        disp.wait(timeout=15)
    except subprocess.TimeoutExpired:
        disp.kill()
    return stats


def run_job(fields):
    build, label, op, n, threads, display = fields[:6]
    extra = dict(v.split("=", 1) for v in (fields[6].split() if len(fields) > 6 else []))
    stamp = time.strftime("%Y%m%d_%H%M%S")
    tag = display.replace(":", "-")
    row = dict.fromkeys(JOB_FIELDS, "")
    row.update(stamp=stamp, build=build, op=op, n=n, threads=threads, display=display,
               load_before=loadavg())
    waited = cool_down()
    row["temp_before_c"] = f"{temp_c():.1f}"
    if float(row["temp_before_c"]) > MAX_C:
        raise SystemExit(f"stopped: {row['temp_before_c']} C before a job (limit {MAX_C} C)")
    log(f"start {'|'.join(fields)} cooled {waited:.0f} s to {row['temp_before_c']} C "
        f"load={row['load_before']} {info()}")
    errf = open(LOG, "a")
    disp = start_display(display, errf) if display != "none" else None
    out = ""
    if op == "sleep":
        t = time.monotonic()
        while time.monotonic() - t < float(n):
            time.sleep(0.5)
        status, tripped, max_c = 0, False, temp_c()
    else:
        out = os.path.join(RES, f"{BOARD}-{build}-{op}-n{n}-t{threads}-{tag}-{stamp}.csv")
        env = dict(os.environ, PQB_X_THREADS=threads, **extra)
        with open(out + ".partial", "w") as f, open(out + ".err", "w") as ef:
            f.write(HDR)
            f.flush()
            proc = subprocess.Popen([os.path.join(BIN_ROOT, build, "pq_bench"), "--board", BOARD,
                                     "--build", label, "--op", op, "-n", n],
                                    stdout=f, stderr=ef, stdin=subprocess.DEVNULL, env=env)
            irq0 = dma_irqs()
            watcher = Watcher(proc)
            status = proc.wait()
            irq1 = dma_irqs()
            row["dma_irqs"] = " ".join(str(b - a) for a, b in zip(irq0, irq1))
            row["signer_cpus"] = " ".join(str(c) for c in sorted(watcher.cpus))
            max_c = watcher.done()
            tripped = watcher.tripped
    stats = stop_display(disp) if disp else {}
    errf.close()
    for k in ("frames", "seconds", "fps", "flush_ms_per_frame", "handler_s", "flush_s"):
        row[k] = stats.get(k, "")
    row["disp_cpu_user_s"] = stats.get("cpu_user_s", "")
    row["disp_cpu_sys_s"] = stats.get("cpu_sys_s", "")
    row["temp_after_c"] = f"{temp_c():.1f}"
    row["temp_max_c"] = f"{max_c:.1f}"
    tf = throttle_flags()
    row["throttled_after"] = tf
    hot = tripped or (tf and tf != "0")
    if out:
        final = out + (".throttled" if hot else "" if status == 0 else ".failed")
        os.rename(out + ".partial", final)
        row["csv"] = os.path.basename(final)
    row["status"] = "hot" if hot else ("ok" if status == 0 else f"exit {status}")
    new = not os.path.exists(JOBS)
    with open(JOBS, "a", newline="") as f:
        w = csv.DictWriter(f, fieldnames=JOB_FIELDS)
        if new:
            w.writeheader()
        w.writerow(row)
    log(f"{row['status']} {'|'.join(fields)} fps={row['fps']} max {row['temp_max_c']} C "
        f"throttled={tf} load={loadavg()} {info()}")
    if hot:
        raise SystemExit(f"stopped: temperature over {MAX_C} C or throttled ({tf})")
    return status == 0


def main():
    plan = sys.argv[1]
    done_path = plan + ".done"
    os.makedirs(RES, exist_ok=True)
    open(done_path, "a").close()
    for name in os.listdir(RES):
        if name.endswith(".partial"):
            os.rename(os.path.join(RES, name), os.path.join(RES, name[:-8] + ".aborted"))

    def on_signal(signum, frame):
        raise SystemExit(f"signal {signum}")

    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGHUP, on_signal)

    app("stop")
    try:
        time.sleep(2)
        clock("queue start")
        log(f"queue start plan={plan} load={loadavg()} throttled={throttle_flags()} "
            f"temp={temp_c():.1f} C")
        with open(plan) as f:
            lines = [l.strip() for l in f if l.strip() and not l.startswith("#")]
        for line in lines:
            with open(done_path) as f:
                if line in (l.strip() for l in f):
                    continue
            tf = throttle_flags()
            if tf and tf != "0":
                log(f"THROTTLED before {line} (get_throttled={tf}); queue stopped")
                return 3
            if run_job(line.split("|")):
                with open(done_path, "a") as f:
                    f.write(line + "\n")
        log("queue end")
        return 0
    finally:
        try:
            clock("queue end")
        except Exception as e:
            log(f"clock check failed: {e!r}")
        app("start")
        time.sleep(3)
        app("status")


if __name__ == "__main__":
    sys.exit(main())
