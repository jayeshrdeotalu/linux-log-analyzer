from monitor.memory_monitor import MemoryMonitor


def test_memory_calculation(tmp_path):
    meminfo = tmp_path / "meminfo"
    meminfo.write_text(
        "MemTotal:       1000 kB\n"
        "MemFree:         100 kB\n"
        "MemAvailable:    250 kB\n",
        encoding="utf-8",
    )
    result = MemoryMonitor(meminfo).read()

    assert result["total_kb"] == 1000
    assert result["available_kb"] == 250
    assert result["used_kb"] == 750
    assert result["utilization_percent"] == 75.0
