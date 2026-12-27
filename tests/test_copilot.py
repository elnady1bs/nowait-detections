import csv
import importlib.util
import json
import pathlib
import zipfile

ROOT = pathlib.Path(__file__).parent.parent


def load(name):
    s = importlib.util.spec_from_file_location(name, ROOT / f"hunting/{name}.py")
    m = importlib.util.module_from_spec(s)
    s.loader.exec_module(m)
    return m


links, reads = load("find_outside_links"), load("copilot_reads")
BASE = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/"


def office(path, *rels):
    body = "".join(f'<Relationship Id="r{i}" Type="{BASE}{k}" Target="{t}"{" TargetMode=\"External\"" if ext else ""}/>' for i, (k, t, ext) in enumerate(rels))
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("word/_rels/document.xml.rels", f'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">{body}</Relationships>')
    return path


def test_picture_from_outside_loads_itself(tmp_path):
    f = office(tmp_path / "a.docx", ("image", "https://pics.example.net/l.png?c=" + "QmFkZ2V0" * 12, True), ("image", "media/image1.png", False))
    [r] = links.scan(f)
    assert r["loads"] and r["data"] and r["host"] == "pics.example.net"
    assert links.main([str(tmp_path)]) == 1


def test_ordinary_link_needs_a_click(tmp_path):
    f = office(tmp_path / "a.pptx", ("hyperlink", "https://example.org/about", True))
    [r] = links.scan(f)
    assert not r["loads"] and not r["data"]
    assert links.main([str(f)]) == 0


def test_our_own_hosts_are_quiet_but_lookalikes_are_not(tmp_path):
    f = office(tmp_path / "a.xlsx", ("image", "https://cdn.example.com/a.png", True), ("image", "https://notexample.com/a.png", True))
    assert [r["host"] for r in links.scan(f, ["example.com"])] == ["notexample.com"]


def test_a_broken_file_does_not_stop_the_scan(tmp_path):
    (tmp_path / "a.docx").write_text("no zip")
    office(tmp_path / "b.docx", ("attachedTemplate", "https://t.example.net/t.dotm", True))
    assert links.main([str(tmp_path)]) == 1


def record(items, prompt_attack=False, **extra):
    return {"Operation": "CopilotInteraction", "CreationTime": "2026-12-28T09:12:00", "UserId": "sara@example.com",
            "CopilotEventData": {"AppHost": "Outlook", "AccessedResources": items, "Messages": [{"isPrompt": True, "JailbreakDetected": prompt_attack}]}, **extra}


def test_quiet_question():
    assert reads.look(record([{"Name": "Minutes.docx", "XPIADetected": False}])) == []


def test_each_reason():
    assert "hidden order" in reads.look(record([{"Name": "Offer", "XPIADetected": True}]))[0]
    assert "trap file" in reads.look(record([{"Name": "Payroll 2027 plan.docx"}]), canary=["payroll 2027"])[0]
    assert "marked as an attack" in reads.look(record([], prompt_attack=True))[0]
    assert "30 items" in reads.look(record([{"Name": str(i)} for i in range(30)]))[0]


def test_blocked_label_is_not_a_read():
    item = {"Name": "Deal.docx", "SensitivityLabelId": "L1", "Status": "success"}
    assert reads.look(record([item]), labels=["L1"])
    assert reads.look(record([{**item, "Status": "failure"}]), labels=["L1"]) == []


def test_all_inputs(tmp_path):
    a, b = record([{"Name": "Offer", "XPIADetected": True}]), {"Operation": "FileAccessed"}
    (tmp_path / "a.json").write_text(json.dumps([a, b]))
    (tmp_path / "a.jsonl").write_text(json.dumps(a) + "\n" + json.dumps(b) + "\n")
    with open(tmp_path / "a.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["RecordId", "AuditData"]), w.writerow(["1", json.dumps(a)]), w.writerow(["2", json.dumps(b)])
    for name in ("a.json", "a.jsonl", "a.csv"):
        assert len(reads.records(str(tmp_path / name))) == 1
        assert reads.main([str(tmp_path / name)]) == 1
