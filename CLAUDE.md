
---

## 10. Environment

| Concern | Value |
|---|---|
| Build host | macOS 15, Apple M4 (arm64), 16 GB RAM |
| Deploy target | Windows + Docker Desktop (WSL2 backend), linux/amd64 |
| Images | Multi-arch via buildx (linux/amd64 + linux/arm64). Digest-pinned. |
| Python | 3.12 via pyenv — never system Python 3.14 |
| Volumes | Named volumes only. No bind mounts. |
| Paths | pathlib + tempfile. No POSIX literals. Assume case-sensitive FS. |
| Sandbox | No local CAPEv2 (arm64 host). Prompt 2.4 targets a hosted API; CAPE stays a swappable backend behind the same connector interface. |
| Service profiles | core / ingest / graph. Never all services at once on 16 GB. |
| WORM retention | 1 day in dev. Real value in deployment config only. |

Claude Code: generate OS-neutral code. No apt commands, no KVM config, no
hardcoded POSIX paths. Do not assume all compose services are running.
