# Terminal V4 (Zero Horizon Built-in App Client)

Terminal V4 is the first native App Client packaged with Zero Horizon.

- **App ID:** `arcum.terminal.v4`
- **Surfaces:** User (`/apps/terminal-v4/user`) and Admin (`/apps/terminal-v4/admin`) served on the existing Zero Horizon HTTPS panel port (`39443` by default; no additional ports opened).
- **Work Modules:** `terminal.workload.fs`, `terminal.workload.pty`, `terminal.workload.sys`
- **Actions:** `terminal.file.list`, `terminal.file.read`, `terminal.file.write`, `terminal.file.mkdir`, `terminal.file.delete`, `terminal.shell.exec`, `terminal.system.status`
- **Status:** AI work, NOT RELEASE, not independently reviewed by a human specialist. In Host OS mode (`host_managed_not_fully_activated`), execution runs under the Host OS Zero Workload boundary with receipt auditing; live Zero OS kernel isolation awaits live Zero OS boot.
