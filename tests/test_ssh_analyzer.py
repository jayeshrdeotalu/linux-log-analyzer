from pathlib import Path

from analyzer.ssh_analyzer import SSHAnalyzer


def test_sample_auth_log_detects_brute_force():
    log = Path(__file__).parents[1] / "sample_logs" / "sample_auth.log"
    result = SSHAnalyzer(threshold=5, window_minutes=10).analyze([log])

    assert result["failed_attempts"] == 6
    assert result["successful_logins"] == 2
    assert result["suspicious_ips"][0]["source_ip"] == "192.0.2.10"
