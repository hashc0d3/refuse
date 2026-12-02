from behavioral_analyzer.collect.auditd import AuditTail, parse_audit_chunk, parse_sockaddr
from behavioral_analyzer.collect.bpftrace import parse_bpf_line
from behavioral_analyzer.collect.merge import merge_observations, raw_events_to_observations
from behavioral_analyzer.models import Observation

AUDIT = """
type=SYSCALL msg=audit(1710000000.100:10): arch=c000003e syscall=59 success=yes exit=0 pid=4242 comm="evil" exe="/tmp/evil" key="bha_exec"
type=SYSCALL msg=audit(1710000000.200:11): arch=c000003e syscall=257 success=yes exit=4 pid=77 comm="spy" exe="/usr/bin/spy" key="bha_input"
type=PATH msg=audit(1710000000.200:11): item=0 name="/dev/input/event2" nametype=NORMAL
type=SYSCALL msg=audit(1710000000.300:12): arch=c000003e syscall=42 success=yes exit=0 pid=77 comm="spy" exe="/usr/bin/spy" key="bha_connect"
type=SOCKADDR msg=audit(1710000000.300:12): saddr=02001F907F0000010000000000000000
type=SYSCALL msg=audit(1710000000.400:13): arch=c000003e syscall=1 pid=9 comm="ok" exe="/usr/bin/ok" key="other"
"""




def test_sockaddr_and_audit_groups():
    assert parse_sockaddr("02001F907F000001") == ("127.0.0.1", 8080)
    observations = {
        item.pid: item for item in raw_events_to_observations(parse_audit_chunk(AUDIT))
    }
    assert 9 not in observations
    assert observations[4242].exe == "/tmp/evil"
    assert "/dev/input/event2" in observations[77].input_paths
    assert observations[77].connections[0].raddr == "127.0.0.1"
    assert observations[77].connections[0].rport == 8080


def test_audit_tail_reads_only_new_lines(tmp_path):
    path = tmp_path / "audit.log"
    path.write_text(AUDIT, encoding="utf-8")
    tail = AuditTail(path)
    assert tail.poll() == []
    with path.open("a", encoding="utf-8") as handle:
        handle.write(
            'type=SYSCALL msg=audit(1710000001.000:99): pid=15 comm="late" exe="/dev/shm/x" key="bha_exec"\n'
        )
    events = tail.poll()
    assert [event.pid for event in events] == [15]


def test_bpf_lines_and_merge():
    opened = parse_bpf_line("OPEN 50 python /home/user/secret_marker.txt")
    assert opened is not None and opened.paths == ["/home/user/secret_marker.txt"]
    connected = parse_bpf_line("CONNECT 50 python 198.51.100.10 8443")
    assert connected is not None and connected.connections[0].rport == 8443
    assert parse_bpf_line("READY behavioral-analyzer") is None
    extra = raw_events_to_observations([opened, connected])
    live = [
        Observation(pid=50, ppid=1, name="python", exe="/usr/bin/python3", cmdline="python3 send.py")
    ]
    merged = {item.pid: item for item in merge_observations(live, extra)}
    assert "/home/user/secret_marker.txt" in merged[50].open_paths
    assert merged[50].connections[0].raddr == "198.51.100.10"
    assert merged[50].exe == "/usr/bin/python3"
