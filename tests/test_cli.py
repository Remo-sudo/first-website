from __future__ import annotations

import json

from phishing_detector.cli import main


def test_cli_scan_json_output(monkeypatch, capsys, tmp_path, fixtures_dir):
    db_path = tmp_path / "cli_test.db"
    monkeypatch.setenv("PHISHING_DB_URL", f"sqlite:///{db_path}")
    monkeypatch.setenv("ENABLE_EXTERNAL_LOOKUPS", "false")
    monkeypatch.setenv("LOG_FILE", str(tmp_path / "cli_test.log"))

    exit_code = main(["scan", str(fixtures_dir / "phishing.eml"), "--json"])
    out = capsys.readouterr().out
    payload = json.loads(out)

    assert exit_code == 1  # HIGH/CRITICAL verdicts exit non-zero
    assert payload["verdict"] in {"HIGH", "CRITICAL"}
    assert payload["findings"]


def test_cli_scan_list_and_show(monkeypatch, capsys, tmp_path, fixtures_dir):
    db_path = tmp_path / "cli_test2.db"
    monkeypatch.setenv("PHISHING_DB_URL", f"sqlite:///{db_path}")
    monkeypatch.setenv("ENABLE_EXTERNAL_LOOKUPS", "false")
    monkeypatch.setenv("LOG_FILE", str(tmp_path / "cli_test2.log"))

    main(["scan", str(fixtures_dir / "benign.eml")])
    capsys.readouterr()

    exit_code = main(["list"])
    out = capsys.readouterr().out
    assert "Lunch tomorrow?" in out
    assert exit_code == 0

    exit_code = main(["show", "1"])
    out = capsys.readouterr().out
    assert "Lunch tomorrow?" in out
    assert exit_code == 0


def test_cli_show_missing_scan_returns_error(monkeypatch, capsys, tmp_path):
    db_path = tmp_path / "cli_test3.db"
    monkeypatch.setenv("PHISHING_DB_URL", f"sqlite:///{db_path}")
    monkeypatch.setenv("LOG_FILE", str(tmp_path / "cli_test3.log"))

    exit_code = main(["show", "999"])
    assert exit_code == 1
