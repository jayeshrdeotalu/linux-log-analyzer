# Viva Questions and Answers

1. **What is the project?** It is a local CLI tool that analyzes SSH/system logs and monitors Linux health.
2. **Why is Python used?** Python provides clear parsing, `/proc` access, reporting, type hints, and testability.
3. **Why is Bash used?** Bash is suitable for activating the environment and scheduling the Python CLI through cron.
4. **Does it modify system state?** No; it is read-only and does not restart services or change permissions.
5. **What is `/var/log/auth.log`?** It is an Ubuntu authentication log containing SSH and account events.
6. **What is `journalctl`?** It queries logs maintained by systemd.
7. **What is `systemctl --failed`?** It lists units that systemd currently considers failed.
8. **How are failed SSH attempts detected?** A regex identifies OpenSSH lines containing `Failed password` or `Invalid user`.
9. **How is brute force detected?** Failed attempts are grouped by source IP and compared with a threshold.
10. **What is an invalid username?** An attempted login for a user name that does not exist on the host.
11. **What is a source IP?** The network address from which an SSH connection originated.
12. **How are timestamps parsed?** The project parses syslog month/day/time fields and combines them with the current year.
13. **What is `/proc`?** A virtual filesystem exposing kernel and process information.
14. **Does `/proc` store data on disk?** No; it presents live kernel data.
15. **What is `/proc/meminfo`?** A virtual file containing memory totals and available memory.
16. **How is used RAM calculated?** Used RAM is total RAM minus available RAM.
17. **Why use `MemAvailable` instead of `MemFree`?** `MemAvailable` better estimates memory usable by applications.
18. **What is `/proc/stat`?** It contains kernel CPU-time counters.
19. **How is CPU utilization calculated?** Two idle and total snapshots are compared using `(1 - idle_delta / total_delta) * 100`.
20. **What are the `/proc/[pid]/status` fields?** They include process name, state, parent PID, and resident-memory information.
21. **What is RSS?** Resident Set Size is memory currently held by a process in physical RAM.
22. **How are process rows sorted?** They are sorted by `VmRSS`, then truncated to the top 10.
23. **What is a world-writable file?** A file or directory for which the other-user write bit is set.
24. **How is a permission represented?** Symbolically, as `rwxr-xr-x`, and numerically as octal such as `0755`.
25. **What is `chmod`?** A command that changes Unix file-mode permission bits.
26. **What is `chown`?** A command that changes a file's user and/or group ownership.
27. **What does `stat.S_IWOTH` check?** It checks the world-write permission bit.
28. **Why exclude `/proc`, `/sys`, and `/dev`?** They are virtual or device-oriented filesystems unrelated to a normal permission audit.
29. **How are permission errors handled?** The audit records them as warnings or errors and continues scanning.
30. **What does `os.walk` do?** It traverses a directory tree recursively.
31. **What is `pwd` used for?** It maps numeric user IDs to login names.
32. **What is `grp` used for?** It maps numeric group IDs to group names.
33. **Why use `subprocess.run`?** It executes read-only Linux utilities with separate arguments and captured output.
34. **How does argument-array subprocess reduce injection risk?** The command and arguments are passed separately, not interpreted as shell text.
35. **What is JSON reporting used for?** It supports structured storage and later automated processing.
36. **What is TXT reporting used for?** It is suitable for human reading and terminal output.
37. **What are severity levels?** `INFO`, `WARNING`, and `CRITICAL` communicate finding importance.
38. **What is overall health status?** A final computed label based on security findings and resource thresholds.
39. **What is cron?** A Linux scheduler that executes commands at configured times.
40. **What cron field runs every 30 minutes?** `*/30 * * * *` in the minute field.
41. **Does the script edit crontab automatically?** No; the user is given instructions and chooses whether to add it.
42. **Why activate a virtual environment?** It ensures consistent Python package availability.
43. **What is the purpose of demo mode?** It provides testable output without actual login or service failures.
44. **Why are unit tests important?** They verify parsing and calculations without changing the real system.
45. **What is a limitation of regex parsing?** Some SSH journal formats differ and may require additional patterns.
46. **Why is a configurable threshold useful?** It allows organizations or students to tune sensitivity.
47. **What permissions require elevation?** Authentication logs and some systemd or journal information may require root or group membership.
48. **What happens on permission denial?** The module adds a clear error and continues where possible.
49. **Why use classes?** Classes separate responsibilities and make modules reusable and testable.
50. **What future improvements are possible?** Real-time monitoring, journal parsing, dashboards, email alerts, and machine-learning anomaly detection.
