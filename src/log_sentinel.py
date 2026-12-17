#!/usr/bin/env python3
"""Log Sentinel: analisa logs de autenticação SSH em Linux.

Detecta tentativas repetidas de login (possível força bruta), resume os IPs e
usuários mais visados e sinaliza logins bem-sucedidos vindos de IPs que antes
falharam várias vezes. Feito para estudo e para uso em laboratório ou em
servidores próprios/autorizados.
"""

from __future__ import annotations

import argparse
import csv
import json
import re
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

# Ex.: Dec 14 19:02:11 servidor sshd[1234]: Failed password for invalid user admin from 203.0.113.10 port 51234 ssh2
FAILED_RE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2}).*"
    r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+) port \d+"
)
# Ex.: Dec 14 19:05:40 servidor sshd[1234]: Accepted password for ivan from 192.168.0.10 port 51240 ssh2
ACCEPTED_RE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2}).*"
    r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>\S+) port \d+"
)
# Formato ISO usado em alguns sistemas: 2026-12-14T19:02:11 ... Failed password ...
ISO_FAILED_RE = re.compile(
    r"^(?P<stamp>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}).*"
    r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+) port \d+"
)
ISO_ACCEPTED_RE = re.compile(
    r"^(?P<stamp>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}).*"
    r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>\S+) port \d+"
)


@dataclass
class Event:
    when: datetime
    user: str
    ip: str
    success: bool


@dataclass
class Alert:
    ip: str
    attempts: int
    users: list[str]
    first_seen: str
    last_seen: str
    succeeded_after: bool = False
    level: str = "ALTO"  # vira "CRÍTICO" se houve login aceito após as falhas


@dataclass
class Report:
    total_lines: int = 0
    failed: int = 0
    accepted: int = 0
    top_ips: list[tuple[str, int]] = field(default_factory=list)
    top_users: list[tuple[str, int]] = field(default_factory=list)
    alerts: list[Alert] = field(default_factory=list)


def _parse_when(match: re.Match, year: int) -> datetime:
    if "stamp" in match.groupdict() and match.group("stamp"):
        return datetime.fromisoformat(match.group("stamp"))
    return datetime.strptime(
        f"{year} {match.group('month')} {match.group('day')} {match.group('time')}",
        "%Y %b %d %H:%M:%S",
    )


def parse_lines(lines, year: int | None = None) -> tuple[list[Event], int]:
    """Extrai eventos de login das linhas do log. Retorna (eventos, total)."""
    year = year or datetime.now().year
    events: list[Event] = []
    total = 0
    for line in lines:
        total += 1
        for regex, success in (
            (FAILED_RE, False),
            (ISO_FAILED_RE, False),
            (ACCEPTED_RE, True),
            (ISO_ACCEPTED_RE, True),
        ):
            match = regex.search(line)
            if match:
                events.append(
                    Event(
                        when=_parse_when(match, year),
                        user=match.group("user"),
                        ip=match.group("ip"),
                        success=success,
                    )
                )
                break
    return events, total


def analyze(
    events: list[Event],
    total_lines: int,
    threshold: int = 5,
    window_minutes: int = 10,
) -> Report:
    """Gera o relatório com alertas de possível força bruta.

    Um IP vira alerta quando acumula pelo menos `threshold` falhas dentro de
    uma janela de `window_minutes` minutos.
    """
    failures = [e for e in events if not e.success]
    successes = [e for e in events if e.success]

    report = Report(
        total_lines=total_lines,
        failed=len(failures),
        accepted=len(successes),
        top_ips=Counter(e.ip for e in failures).most_common(10),
        top_users=Counter(e.user for e in failures).most_common(10),
    )

    by_ip: dict[str, list[Event]] = defaultdict(list)
    for event in failures:
        by_ip[event.ip].append(event)

    window = timedelta(minutes=window_minutes)
    successes_by_ip: dict[str, list[Event]] = defaultdict(list)
    for event in successes:
        successes_by_ip[event.ip].append(event)

    for ip, ip_failures in by_ip.items():
        ip_failures.sort(key=lambda e: e.when)
        # Janela deslizante: acha o trecho com mais falhas dentro da janela.
        worst = 0
        worst_start = worst_end = 0
        start = 0
        for end, event in enumerate(ip_failures):
            while event.when - ip_failures[start].when > window:
                start += 1
            if end - start + 1 > worst:
                worst = end - start + 1
                worst_start, worst_end = start, end
        if worst >= threshold:
            trecho = ip_failures[worst_start : worst_end + 1]
            # Só é crítico se o login aceito veio DEPOIS do trecho de falhas;
            # um sucesso anterior (ex.: o próprio dono mais cedo) não conta.
            succeeded_after = any(
                e.when > trecho[-1].when for e in successes_by_ip.get(ip, [])
            )
            report.alerts.append(
                Alert(
                    ip=ip,
                    attempts=worst,
                    users=sorted({e.user for e in trecho}),
                    first_seen=trecho[0].when.isoformat(sep=" "),
                    last_seen=trecho[-1].when.isoformat(sep=" "),
                    succeeded_after=succeeded_after,
                    level="CRÍTICO" if succeeded_after else "ALTO",
                )
            )

    report.alerts.sort(key=lambda a: a.attempts, reverse=True)
    return report


def report_to_dict(report: Report) -> dict:
    return {
        "total_lines": report.total_lines,
        "failed_logins": report.failed,
        "accepted_logins": report.accepted,
        "top_source_ips": [
            {"ip": ip, "failed_attempts": count} for ip, count in report.top_ips
        ],
        "top_targeted_users": [
            {"user": user, "failed_attempts": count}
            for user, count in report.top_users
        ],
        "brute_force_alerts": [
            {
                "ip": alert.ip,
                "failed_attempts": alert.attempts,
                "targeted_users": alert.users,
                "first_seen": alert.first_seen,
                "last_seen": alert.last_seen,
                "login_succeeded_after_failures": alert.succeeded_after,
                "level": alert.level,
            }
            for alert in report.alerts
        ],
    }


def format_text(report: Report) -> str:
    lines = [
        "=== Log Sentinel — relatório de autenticação SSH ===",
        f"Linhas analisadas: {report.total_lines}",
        f"Logins que falharam: {report.failed}",
        f"Logins aceitos: {report.accepted}",
        "",
        "IPs com mais tentativas que falharam:",
    ]
    lines += [f"  {ip}: {count}" for ip, count in report.top_ips] or ["  (nenhum)"]
    lines += ["", "Usuários mais visados:"]
    lines += [f"  {user}: {count}" for user, count in report.top_users] or ["  (nenhum)"]
    lines += ["", "Alertas de possível força bruta:"]
    if not report.alerts:
        lines.append("  Nenhum alerta no critério configurado.")
    for alert in report.alerts:
        extra = (
            " ATENÇÃO: houve login aceito desse IP depois das falhas."
            if alert.succeeded_after
            else ""
        )
        lines.append(
            f"  [{alert.level}] {alert.ip}: {alert.attempts} falhas entre {alert.first_seen} e "
            f"{alert.last_seen}, usuários {', '.join(alert.users)}.{extra}"
        )
    return "\n".join(lines)


def write_csv(report: Report, path: Path) -> None:
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(
            ["ip", "level", "failed_attempts", "targeted_users", "first_seen",
             "last_seen", "login_succeeded_after_failures"]
        )
        for alert in report.alerts:
            writer.writerow(
                [alert.ip, alert.level, alert.attempts, ";".join(alert.users),
                 alert.first_seen, alert.last_seen, alert.succeeded_after]
            )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Analisa logs de autenticação SSH (auth.log/secure) em busca "
        "de tentativas repetidas de login."
    )
    parser.add_argument("logfile", help="Caminho do arquivo de log")
    parser.add_argument(
        "--threshold", type=int, default=5,
        help="Falhas mínimas na janela para gerar alerta (padrão: 5)",
    )
    parser.add_argument(
        "--window", type=int, default=10,
        help="Janela de tempo do alerta, em minutos (padrão: 10)",
    )
    parser.add_argument(
        "--year", type=int, default=None,
        help="Ano dos registros sem ano no log (padrão: ano atual)",
    )
    parser.add_argument("--json", metavar="ARQUIVO", help="Salva o relatório em JSON")
    parser.add_argument("--csv", metavar="ARQUIVO", help="Salva os alertas em CSV")
    args = parser.parse_args(argv)

    path = Path(args.logfile)
    if not path.is_file():
        print(f"Arquivo não encontrado: {path}", file=sys.stderr)
        return 2

    with path.open(encoding="utf-8", errors="ignore") as handle:
        events, total = parse_lines(handle, year=args.year)

    report = analyze(events, total, threshold=args.threshold, window_minutes=args.window)
    print(format_text(report))

    if args.json:
        Path(args.json).write_text(
            json.dumps(report_to_dict(report), indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
    if args.csv:
        write_csv(report, Path(args.csv))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
