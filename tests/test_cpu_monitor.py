from monitor.cpu_monitor import CPUMonitor


def test_cpu_utilization_calculation():
    monitor = CPUMonitor()
    first = (100, 200)
    second = (150, 300)

    assert monitor.calculate(first, second) == 50.0
