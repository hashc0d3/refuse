from behavioral_analyzer.respond.responder import block_allowed, suspend_allowed


def test_safety_interlocks():
    assert suspend_allowed(1, "systemd", set()) is False
    assert suspend_allowed(50, "python", {50}) is False
    assert suspend_allowed(80, "Xorg", set()) is False
    assert suspend_allowed(81, "python", set()) is True
    assert block_allowed("127.0.0.1") is False
    assert block_allowed("10.1.1.1") is False
    assert block_allowed("192.168.0.10") is False
    assert block_allowed("203.0.113.5") is False
    assert block_allowed("8.8.8.8") is True
