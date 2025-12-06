import time, os, re

LOG_PATH = os.path.join(os.path.dirname(__file__), "backend.log")
ALERT_PATTERNS = [
    re.compile(r"auth_anomaly"),
    re.compile(r"Rate limit exceeded"),
    re.compile(r"login_fail"),
]

def scan_line(line: str):
    if any(p.search(line) for p in ALERT_PATTERNS):
        print(f"ALERT | {line.strip()}")

def main():
    print("NeonMoon Ops Watcher started.")
    # tail-like loop
    with open(LOG_PATH, "r") as f:
        f.seek(0, os.SEEK_END)
        while True:
            line = f.readline()
            if not line:
                time.sleep(0.5)
                continue
            scan_line(line)

if __name__ == "__main__":
    main()
