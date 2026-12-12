#!/usr/bin/env python3
"""
Speed exploration, display on: stands in for the SeedSigner app's display while another
process signs. Shows the LVGL loading screen with the progress bar on the ST7789, as the
prototype's P2MRSignView does, and reports the frames drawn while it ran. Started and
stopped by x_pi_display_queue.py; needs the benchmark build of seedsigner_lvgl_screens
(flush_stats(), the progress timer and its setters) in lib/ beside this file.

    python3 x_pi_display_load.py MODE

MODE:
    still         the bar at 37%, never moving (the progress timer runs but has nothing
                  to apply)
    bar:T         the progress timer runs every T ms and moves the bar one percent per
                  tick by itself (no host thread wakes)
    bar:T:R       the same with the display's refresh timer set to R ms (default 33)
    post:T        the progress timer runs every T ms and applies what a Python thread
                  posts every 10 ms (the host posting, as the app's progress callback
                  does)

Prints READY once the screen is up and settled, then waits for a line on stdin. Then
prints one JSON line (frames drawn, seconds, the process's CPU seconds, and the time spent
in the flush and in lv_timer_handler between READY and the stop line), blanks the panel,
and exits.
"""
import json
import os
import sys
import threading
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib"))
import seedsigner_lvgl_screens as lv  # noqa: E402

TEXT = "Signing with SHRINCS..."
SETTLE_S = 1.5


def main():
    parts = sys.argv[1].split(":")
    kind = parts[0]
    period = int(parts[1]) if len(parts) > 1 else 0
    refr = int(parts[2]) if len(parts) > 2 else 0
    if kind not in ("still", "bar", "post"):
        raise SystemExit("mode: still, bar:T[:R], or post:T")

    lv.native_display_init(width=240, height=240)
    lv.lvgl_init(hor_res=240, ver_res=240)
    lv.set_screensaver_timeout(0)
    if refr:
        lv.set_refr_period(refr)
    lv.loading_spinner_screen({"text": TEXT, "progress": 37 if kind == "still" else 0})

    stop = threading.Event()
    if kind == "bar":
        lv.loading_spinner_set_period(period)
        lv.loading_spinner_autoadvance(True)
    elif kind == "post":
        lv.loading_spinner_set_period(period)

        def poster():
            value = 0
            while not stop.wait(0.010):
                value = (value + 1) % 101
                lv.loading_spinner_set_progress(value)

        threading.Thread(target=poster, daemon=True).start()

    time.sleep(SETTLE_S)
    f0, flush0, handler0 = lv.flush_stats()
    t0 = time.monotonic()
    c0 = os.times()
    print("READY", flush=True)

    sys.stdin.readline()

    f1, flush1, handler1 = lv.flush_stats()
    t1 = time.monotonic()
    c1 = os.times()
    stop.set()
    seconds = t1 - t0
    frames = f1 - f0
    print(json.dumps({
        "mode": sys.argv[1],
        "frames": frames,
        "seconds": round(seconds, 4),
        "fps": round(frames / seconds, 3) if seconds > 0 else None,
        "cpu_user_s": round(c1.user - c0.user, 3),
        "cpu_sys_s": round(c1.system - c0.system, 3),
        "flush_ms_per_frame": round((flush1 - flush0) / 1e6 / frames, 3) if frames else None,
        "handler_s": round((handler1 - handler0) / 1e9, 4),
        "flush_s": round((flush1 - flush0) / 1e9, 4),
    }), flush=True)

    lv.loading_spinner_autoadvance(False)
    lv.clear_screen()
    time.sleep(0.3)
    lv.lvgl_shutdown()
    lv.native_display_shutdown()


if __name__ == "__main__":
    main()
