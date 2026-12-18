from unittest.mock import patch

from analyzer.service_analyzer import ServiceAnalyzer


def test_failed_service_result_from_systemctl():
    completed = type(
        "Completed",
        (),
        {"stdout": "example.service loaded failed failed\n", "stderr": "", "returncode": 0},
    )()
    with patch("analyzer.service_analyzer.subprocess.run", side_effect=[completed, completed]):
        result = ServiceAnalyzer().get_failed_services()

    assert result["failed_services"][0]["service"] == "example.service"
