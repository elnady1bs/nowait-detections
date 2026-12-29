#!/usr/bin/env python3
"""Makes the evidence for case 16. Nobody recorded a slow download for us, so this is an invented company with 51 days of reads. The seed is fixed: each run gives the same file.

  python3 catch/016-slow-download/make.py      writes events/made.jsonl

The thief uses the account of the web shop. Each day he takes 250 old files that the shop never opened. The rows are counted by catch/windows.py, the same code that you use."""
import datetime, json, pathlib, random, sys
HERE = pathlib.Path(__file__).resolve().parent; sys.path.insert(0, str(HERE.parent)); import windows
DAYS, START, THIEF = 51, datetime.date(2026, 11, 1), 31


def reads():
    r = random.Random(16); size = lambda key, mean: int(random.Random(key).uniform(0.5, 1.5) * mean)
    def get(day, who, key, mean): return {"eventTime": f"{START + datetime.timedelta(day)}T{r.randrange(24):02d}:{r.randrange(60):02d}:{r.randrange(60):02d}Z", "eventName": "GetObject", "userIdentity": {"type": "AssumedRole", "sessionContext": {"sessionIssuer": {"userName": who}}}, "requestParameters": {"key": key}, "additionalEventData": {"bytesTransferredOut": size(key, mean)}}
    for d in range(DAYS):
        for i in range(900): yield get(d, "web-shop", f"products/{r.randrange(700)}.jpg", 500_000)
        for i in range(r.randrange(15, 26)): yield get(d, "web-shop", f"products/new-{d}-{i}.jpg", 500_000)
        for i in range(r.randrange(380, 421)): yield get(d, "backup-job", f"all/{d}-{i}", 5_000_000)
        for i in range(30): yield get(d, "report-writer", f"reports/{r.randrange(120)}.csv", 1_000_000)
        if d in (29, 44):
            for i in range(120): yield get(d, "report-writer", f"reports/{i}.csv", 1_000_000)
            for i in range(120): yield get(d, "report-writer", f"reports/{i}.csv", 1_000_000)
        if d >= THIEF:
            for i in range(250): yield get(d, "web-shop", f"invoices/{(d - THIEF) * 250 + i}.pdf", 400_000)


def main():
    rows = []
    for who, _, x in windows.downloads(reads()):
        d = (datetime.date.fromisoformat(x["start"]) - START).days
        if d < 24: continue
        what = {"backup-job": "the backup reads every new file", "report-writer": "the big report of a colleague" if d in (29, 44) else "a normal day of a colleague", "web-shop": "a normal day of the shop"}[who]
        if who == "web-shop" and d >= THIEF: what = "the thief behind the shop" if x["times_its_usual_new_files"] >= 5 else "the thief, after his files became normal"
        rows.append((what, {"identity": who, **x}))
    rows.sort(key=lambda x: (x[1]["start"], x[1]["identity"]))
    (HERE / "events").mkdir(exist_ok=True); (HERE / "events/made.jsonl").write_text("".join(json.dumps({"id": f"d{i}", "what": w, "event": e}, separators=(",", ":")) + "\n" for i, (w, e) in enumerate(rows, 1)))
    return rows


if __name__ == "__main__":
    for w, e in main(): print(w, e)
