"""Operator-facing messages for Pktmon sessions that the app does not own. Pure logic; no pktmon call."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from integrityguard import pktmon_capture as pc  # noqa: E402


def test_background_collection_is_named_and_not_stopped():
    text = (r"Log file: F:\New\integrityguard\outputs\lab\fresh_host\seg-20261129T100000Z.etl"
            "\nState: Running\n")
    message = pc.describe_pktmon_session(text)
    assert "FreshHostCapture" in message
    assert "не останавливает" in message


def test_unknown_foreign_session_shows_its_path_and_is_not_stopped():
    text = r"Log file: D:\other\capture.etl" + "\nState: Running\n"
    message = pc.describe_pktmon_session(text)
    assert r"D:\other\capture.etl" in message
    assert "не принадлежит приложению" in message


def test_unrecognised_session_text_is_reported_without_a_path():
    message = pc.describe_pktmon_session("Something unexpected\n")
    assert "не распознан" in message
    assert "не остановлена" in message
