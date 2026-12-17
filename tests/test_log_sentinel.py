import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from datetime import datetime, timedelta  # noqa: E402

from log_sentinel import Event, analyze, parse_lines  # noqa: E402

SAMPLE = Path(__file__).resolve().parents[1] / "samples" / "auth-exemplo.log"


def load():
    with SAMPLE.open(encoding="utf-8") as handle:
        return parse_lines(handle, year=2026)


def test_parse_counts_events():
    events, total = load()
    assert total == 10
    assert sum(1 for e in events if not e.success) == 7
    assert sum(1 for e in events if e.success) == 2


def test_detects_brute_force_alert():
    events, total = load()
    report = analyze(events, total, threshold=5, window_minutes=10)
    assert len(report.alerts) == 1
    alert = report.alerts[0]
    assert alert.ip == "203.0.113.10"
    assert alert.attempts == 6
    assert "root" in alert.users
    assert alert.succeeded_after is False


def test_no_alert_above_threshold():
    events, total = load()
    report = analyze(events, total, threshold=50, window_minutes=10)
    assert report.alerts == []


def _falhas(ip="203.0.113.99", n=6, inicio=datetime(2026, 12, 14, 19, 0)):
    return [
        Event(when=inicio + timedelta(seconds=30 * i), user="root", ip=ip, success=False)
        for i in range(n)
    ]


def test_success_after_failures_is_critical():
    eventos = _falhas()
    eventos.append(
        Event(when=datetime(2026, 12, 14, 19, 10), user="root",
              ip="203.0.113.99", success=True)
    )
    report = analyze(eventos, len(eventos), threshold=5, window_minutes=10)
    assert len(report.alerts) == 1
    assert report.alerts[0].succeeded_after is True
    assert report.alerts[0].level == "CRÍTICO"


def test_success_before_failures_is_not_critical():
    eventos = [
        Event(when=datetime(2026, 12, 14, 18, 0), user="ivan",
              ip="203.0.113.99", success=True)
    ] + _falhas()
    report = analyze(eventos, len(eventos), threshold=5, window_minutes=10)
    assert len(report.alerts) == 1
    assert report.alerts[0].succeeded_after is False
    assert report.alerts[0].level == "ALTO"


def test_scattered_failures_do_not_alert():
    # 6 falhas, mas espalhadas de hora em hora: fora da janela de 10 minutos.
    eventos = _falhas(n=6)
    eventos = [
        Event(when=e.when + timedelta(hours=i), user=e.user, ip=e.ip, success=False)
        for i, e in enumerate(eventos)
    ]
    report = analyze(eventos, len(eventos), threshold=5, window_minutes=10)
    assert report.alerts == []
