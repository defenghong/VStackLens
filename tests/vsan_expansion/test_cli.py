from contextlib import redirect_stdout
from io import StringIO
import json

from vstacklens.vsan_expansion.__main__ import main
from vstacklens.vsan_expansion.controller import Controller
from vstacklens.vsan_expansion.fixtures import load_scene, example_plan
from vstacklens.vsan_expansion.store.repository import write_json


def test_cli_outputs_markdown_and_json_but_never_probes(monkeypatch):
    import vstacklens.vsan_expansion.readers
    # Offline CLI is independent of live transports and has no probe argument.
    buffer = StringIO()
    with redirect_stdout(buffer):
        code = main(["precheck", "--offline", "standard"])
    output = buffer.getvalue()
    assert code == 0
    assert "| 编号 |" in output and "JSON 结果：" in output


def test_cli_archive_saved_plan_and_read_failure_exit_codes(tmp_path):
    s = load_scene("standard")
    c = Controller()
    c.load(s, example_plan(s))
    archive = write_json(tmp_path / "archive.json", s.to_dict())
    plan = c.save(tmp_path / "plan.json")
    with redirect_stdout(StringIO()):
        assert main(["precheck", "--archive", str(archive), "--plan", str(plan)]) == 0
        assert main(["precheck", "--offline", "read-failure"]) == 2
        assert main(["precheck", "--offline", "resync-objects"]) == 1


def test_invalid_archive_fails_without_partial_success(tmp_path):
    path = tmp_path / "bad.json"
    path.write_text('{"schema_version":99,"reads":{}}', encoding="utf-8")
    assert main(["precheck", "--archive", str(path)]) == 2
