from datetime import timezone

from log_analysis_script.parser import parse


def test_parse_combined_normalizes_to_utc():
    line = (
        '198.51.100.10 - - [26/Dec/2026:12:00:00 +0200] '
        '"GET /admin HTTP/1.1" 404 123 "-" "nikto/2.5"'
    )
    ev = parse(line)
    assert ev is not None
    assert ev.source_ip == "198.51.100.10"
    assert ev.status_code == 404
    assert ev.path == "/admin"
    assert ev.method == "GET"
    assert ev.timestamp.tzinfo == timezone.utc
    assert ev.timestamp.hour == 10


def test_parse_syslog_naive_becomes_utc():
    line = 'Dec 26 10:00:05 web01 nginx[100]: 198.51.100.10 "GET /wp-login.php HTTP/1.1" 403 10 "-" "ua/1"'
    ev = parse(line)
    assert ev is not None
    assert ev.source_ip == "198.51.100.10"
    assert ev.host == "web01"
    assert ev.status_code == 403
    assert ev.timestamp.tzinfo == timezone.utc


def test_parse_syslog_without_ip_returns_none():
    line = "Dec 26 10:00:05 web01 cron[42]: (root) CMD (/usr/local/bin/backup)"
    assert parse(line) is None


def test_parse_syslog_auth_does_not_capture_pid_or_ip_octet_as_status():
    line = "Dec 26 10:00:05 web01 sshd[912]: Failed password for invalid user admin from 198.51.100.5 port 51234 ssh2"
    ev = parse(line)
    assert ev is not None
    assert ev.source == "auth"
    assert ev.source_ip == "198.51.100.5"
    assert ev.status_code is None


def test_parse_ignores_non_http_three_digit_numbers():
    line = 'Dec 26 10:00:05 web01 app[12]: 198.51.100.5 "GET /ok HTTP/1.1" 999 050 "-" "ua/1"'
    ev = parse(line)
    assert ev is not None
    assert ev.status_code is None


def test_parse_heuristic_fallback():
    line = '2026-12-26T10:00:05 svc 203.0.113.7 "POST /login HTTP/1.1" 401 "-" "curl/8.0"'
    ev = parse(line)
    assert ev is not None
    assert ev.source_ip == "203.0.113.7"
    assert ev.method == "POST"
    assert ev.path == "/login"
    assert ev.status_code == 401
    assert ev.timestamp.tzinfo == timezone.utc
