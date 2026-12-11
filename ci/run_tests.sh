#!/usr/bin/env bash
# Key-path tap test inside the budtmo emulator container.
# Coordinates are fractions of the real wm size; every step is
# screenshotted and recorded in out/results.json. A failed step is
# recorded, not fatal to the remaining steps.
set -u
PKG="${PKG:-com.henau.campus_service}"
mkdir -p out/shots
if [ "${CI_HOST_ADB:-0}" = "1" ]; then
  ADB() { adb "$@"; }
  pull_file() { adb pull "$1" "$2" >/dev/null 2>&1; }
else
  ADB() { docker exec android adb "$@"; }
  pull_file() { docker cp "android:$1" "$2" >/dev/null 2>&1; }
fi
SHELL() { ADB shell "$@"; }
ensure_device() { # budtmo emulator adb can drop to offline after install
  for i in $(seq 1 3); do
    st=$(ADB get-state 2>/dev/null | tr -d '\r')
    [ "$st" = "device" ] && return 0
    echo "adb state '$st', reconnecting ($i)"
    ADB reconnect offline >/dev/null 2>&1 || true
    sleep 5
  done
  ADB devices || true
  return 1
}

SIZE=$(SHELL wm size | tr -d '\r' | grep -oE '[0-9]+x[0-9]+' | tail -1)
W=${SIZE%x*}; H=${SIZE#*x}
echo "screen ${W}x${H}"

RESULTS=out/results.json
echo '{"steps":[]}' > "$RESULTS"
record() { # name ok note
  python3 - "$1" "$2" "$3" <<'PY'
import json, sys
p = "out/results.json"
d = json.load(open(p))
d["steps"].append({"name": sys.argv[1], "ok": sys.argv[2] == "1", "note": sys.argv[3]})
json.dump(d, open(p, "w"), ensure_ascii=False, indent=1)
PY
}
shot() { # name
  SHELL screencap -p /sdcard/shot.png >/dev/null 2>&1
  pull_file /sdcard/shot.png "out/shots/$1.png"
  [ -s "out/shots/$1.png" ]
}
tap() { # xfrac yfrac
  local x y
  x=$(python3 -c "print(int($W*$1))"); y=$(python3 -c "print(int($H*$2))")
  SHELL input tap "$x" "$y" >/dev/null 2>&1
}
swipe_up() { SHELL input swipe $((W/2)) $((H*3/4)) $((W/2)) $((H/4)) 300 >/dev/null 2>&1; }
alive() { SHELL pidof "$PKG" 2>/dev/null | tr -d '\r' | grep -qE '^[0-9]+'; }
step() { # name sleep_after
  sleep "${2:-2}"
  ensure_device >/dev/null 2>&1 || true
  if alive && shot "$1"; then record "$1" 1 "alive+screenshot"; else record "$1" 0 "process dead or no screenshot"; fi
}

# --- launch (splash ~2s) ---
ensure_device || true
ACT=$(SHELL cmd package resolve-activity --brief -a android.intent.action.MAIN -c android.intent.category.LAUNCHER "$PKG" 2>/dev/null | tr -d '\r' | tail -1)
echo "launch activity: $ACT" | tee out/diag.txt
SHELL am start -W -n "$ACT" >> out/diag.txt 2>&1 || \
  SHELL monkey -p "$PKG" -c android.intent.category.LAUNCHER 1 >> out/diag.txt 2>&1
step 01-launch-today 6
if ! alive; then
  timeout 30 ADB logcat -d -t 400 >> out/diag.txt 2>&1 || true
  SHELL dumpsys package "$PKG" 2>/dev/null | grep -E "version|primaryCpuAbi|codePath" >> out/diag.txt || true
fi
# DSH check: UI tree must contain text nodes (empty-screen guard)
SHELL uiautomator dump /sdcard/ui.xml >/dev/null 2>&1
pull_file /sdcard/ui.xml out/ui-launch.xml || true
if grep -qE '(text|content-desc)="[^"]' out/ui-launch.xml 2>/dev/null; then
  record 01b-ui-tree 1 "text nodes present"
else
  record 01b-ui-tree 0 "no text nodes in UI tree"
fi

# --- five tabs: today/week/services/express/me ---
for i in 1 2 3 4 5; do
  x=$(python3 -c "print(0.1+0.2*($i-1))")
  tap "$x" 0.945
  step "02-tab$i" 2
done
tap 0.1 0.945; step 03-back-today 2

# --- search: header entry top area, type, close with X / back ---
tap 0.635 0.085; step 04-search-open 2
SHELL input text "suanfa" >/dev/null 2>&1; step 05-search-typed 2
SHELL input keyevent 4 >/dev/null 2>&1; step 06-search-back1 1
SHELL input keyevent 4 >/dev/null 2>&1; step 07-search-closed 2

# --- sync dialog open/close (today page sync button area) ---
tap 0.82 0.30; step 08-sync-tap 2
SHELL input keyevent 4 >/dev/null 2>&1; step 09-sync-closed 2
# tap elsewhere must still work after dialog (overlay-freeze regression)
tap 0.5 0.945; step 10-after-dialog-tab 2
tap 0.1 0.945; sleep 1

# --- services page entries ---
tap 0.5 0.945; step 11-services 2
swipe_up; step 12-services-scroll 1
tap 0.25 0.35; step 13-service-entry 3
SHELL input keyevent 4 >/dev/null 2>&1; step 14-service-back 2

# --- theme switch on me page (scroll to theme section, tap a theme) ---
tap 0.9 0.945; step 15-me 2
swipe_up; swipe_up; step 16-me-scroll 1
tap 0.3 0.45; step 17-theme-tap 3
tap 0.1 0.945; step 18-theme-today 2

# --- framestats: exercise scroll + tab switches ~20s (recorded) ---
SHELL dumpsys gfxinfo "$PKG" reset >/dev/null 2>&1
SHELL "nohup screenrecord --time-limit 30 /sdcard/exercise.mp4 >/dev/null 2>&1 &" >/dev/null 2>&1 || true
for r in 1 2 3 4; do
  swipe_up; sleep 1
  tap 0.3 0.945; sleep 1
  tap 0.5 0.945; sleep 1
  tap 0.1 0.945; sleep 1
done
SHELL dumpsys gfxinfo "$PKG" framestats > out/framestats-raw.txt 2>/dev/null
SHELL dumpsys gfxinfo "$PKG" >> out/framestats-raw.txt 2>/dev/null
python3 ci/framestats_parse.py --label emulator-14 out/framestats-raw.txt \
  > out/framestats.json || echo '{"frames":0}' > out/framestats.json
cat out/framestats.json
# Flutter Vulkan/Impeller renders via SurfaceView: gfxinfo reports
# 0 frames. Fall back to recording frame count/duration as fps proxy.
if command -v ffprobe >/dev/null 2>&1 && [ -s out/exercise.mp4 ]; then
  ffprobe -v error -count_frames -select_streams v:0     -show_entries stream=nb_read_frames,avg_frame_rate,duration     -of json out/exercise.mp4 > out/video-stats.json 2>/dev/null || true
  cat out/video-stats.json 2>/dev/null || true
fi
shot 19-final || true
SHELL pkill -INT screenrecord >/dev/null 2>&1 || true
sleep 3
pull_file /sdcard/exercise.mp4 out/exercise.mp4 || true
# Flutter Vulkan/Impeller renders via SurfaceView: gfxinfo reports
# 0 frames. Fall back to recording frame count/duration as fps proxy.
if command -v ffprobe >/dev/null 2>&1 && [ -s out/exercise.mp4 ]; then
  ffprobe -v error -count_frames -select_streams v:0 \
    -show_entries stream=nb_read_frames,avg_frame_rate,duration \
    -of json out/exercise.mp4 > out/video-stats.json 2>/dev/null || true
  cat out/video-stats.json 2>/dev/null || true
fi

alive && record 20-final-alive 1 "process alive at end" || record 20-final-alive 0 "process dead at end"
cat "$RESULTS"

# --- DSH verdict: black screen (<20KB), identical consecutive shots
# (navigation did not happen), missing/tiny recording (motion dead).
# Any hard fail -> exit 1 so the pipeline goes red. ---
python3 - <<'PY'
import hashlib, json, os, sys
d = json.load(open("out/results.json"))
fails = [s["name"] for s in d["steps"] if not s["ok"]]
shots = sorted(os.listdir("out/shots"))
prev = None
for name in shots:
    p = os.path.join("out/shots", name)
    size = os.path.getsize(p)
    md5 = hashlib.md5(open(p, "rb").read()).hexdigest()
    if size < 20 * 1024:
        fails.append(f"{name}:black-or-empty({size}B)")
    if prev and md5 == prev[1] and name.startswith("02-tab") and not name.startswith("02-tab1"):
        fails.append(f"{name}:identical-to-{prev[0]}")
    prev = (name, md5)
rec = "out/exercise.mp4"
if not os.path.exists(rec) or os.path.getsize(rec) < 50 * 1024:
    fails.append("exercise.mp4:missing-or-tiny")
d["dsh_fails"] = fails
d["dsh_verdict"] = "FAIL" if fails else "PASS"
json.dump(d, open("out/results.json", "w"), ensure_ascii=False, indent=1)
print("DSH verdict:", d["dsh_verdict"], fails)
sys.exit(1 if fails else 0)
PY
