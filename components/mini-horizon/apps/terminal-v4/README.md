# Terminal V4 (Zero Horizon Built-in App Client)

Terminal V4 is the real Arcum Terminal V4 App Client packaged with Zero Horizon.

- **App ID:** `arcum.terminal.v4`
- **User surface:** `https://<host>:39444/` (real xterm/PTY console and File Manager)
- **Admin surface:** `https://<host>:39445/` (real Arcum Administration UI)
- **Panel card:** grouped App Client on `https://<host>:39443/` with Domains, Admin, and User
- **Work Modules:** `terminal.workload.fs`, `terminal.workload.pty`, `terminal.workload.sys`
- **Actions:** `terminal.file.list`, `terminal.file.read`, `terminal.file.write`, `terminal.file.mkdir`, `terminal.file.delete`, `terminal.shell.exec`, `terminal.system.status`
- **Status:** AI work, NOT RELEASE, not independently reviewed by a human specialist. In Host OS mode (`host_managed_not_fully_activated`), execution runs under the Host OS Zero Workload boundary with receipt auditing; live Zero OS kernel isolation awaits live Zero OS boot.
