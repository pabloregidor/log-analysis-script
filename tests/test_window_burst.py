from log_analysis_script.__main__ import _is_error_event
from log_analysis_script.burst import Burst
from log_analysis_script.parser import parse
from log_analysis_script.window import Window


def test_window_and_burst_accept_mixed_aware_and_naive_logs():
    combined = (
        '198.51.100.1 - - [26/Dec/2026:12:00:00 +0200] '
        '"GET /a HTTP/1.1" 404 10 "-" "scan/1"'
    )
    syslog = (
        'Dec 26 10:00:02 web01 nginx[10]: '
        '198.51.100.1 "GET /b HTTP/1.1" 403 10 "-" "scan/1"'
    )
    ev1 = parse(combined)
    ev2 = parse(syslog)
    assert ev1 is not None and ev2 is not None

    window = Window(window=10, threshold=2)
    assert window.insert(ev1) is False
    assert window.insert(ev2) is True

    events = [ev for _, ev in window.event_queue["198.51.100.1"]]
    burst = Burst.from_events("198.51.100.1", events)
    assert burst.count == 2
    assert burst.paths == {"/a", "/b"}
    assert burst.status_codes == {403, 404}
    assert burst.level == "warning"


def test_window_expires_old_events():
    w = Window(window=5, threshold=2)
    ev1 = parse('Dec 26 10:00:00 web01 nginx[1]: 198.51.100.2 "GET /a HTTP/1.1" 404 10 "-" "ua"')
    ev2 = parse('Dec 26 10:00:10 web01 nginx[2]: 198.51.100.2 "GET /b HTTP/1.1" 404 10 "-" "ua"')
    assert ev1 is not None and ev2 is not None

    assert w.insert(ev1) is False
    assert w.insert(ev2) is False
    assert len(w.event_queue["198.51.100.2"]) == 1


def test_burst_add_event_updates_bounds_and_sets():
    ev1 = parse('Dec 26 10:00:05 web01 nginx[1]: 198.51.100.3 "GET /p1 HTTP/1.1" 404 10 "-" "ua1"')
    ev2 = parse('Dec 26 10:00:01 web01 nginx[2]: 198.51.100.3 "GET /p2 HTTP/1.1" 403 10 "-" "ua2"')
    assert ev1 is not None and ev2 is not None

    burst = Burst.from_events("198.51.100.3", [ev1])
    burst.add_event(ev2)
    assert burst.count == 2
    assert burst.start == ev2.timestamp
    assert burst.end == ev1.timestamp
    assert burst.paths == {"/p1", "/p2"}
    assert burst.user_agents == {"ua1", "ua2"}


def test_is_error_event_filters_normal_traffic():
    ok_web = parse('Dec 26 10:00:00 web01 nginx[1]: 198.51.100.4 "GET / HTTP/1.1" 200 10 "-" "ua"')
    err_web = parse('Dec 26 10:00:01 web01 nginx[2]: 198.51.100.4 "GET /admin HTTP/1.1" 404 10 "-" "ua"')
    ok_auth = parse("Dec 26 10:00:02 web01 sshd[10]: Accepted password for user from 198.51.100.4 port 22 ssh2")
    fail_auth = parse("Dec 26 10:00:03 web01 sshd[11]: Failed password for root from 198.51.100.4 port 22 ssh2")
    assert ok_web and err_web and ok_auth and fail_auth

    assert _is_error_event(ok_web) is False
    assert _is_error_event(err_web) is True
    assert _is_error_event(ok_auth) is False
    assert _is_error_event(fail_auth) is True
