# MeowSec Web UI

Modern, dark-mode, responsive web interface and Node.js process bridge for **MeowSec** (`MeowSec-master` Digital Forensics & File Analysis).

## Quick Start

```powershell
npm install
npm run dev
```

Open `http://127.0.0.1:5173` (the Node.js API bridge listens on `http://127.0.0.1:3001`).

For a single-process production server:

```powershell
npm run build
npm start
```

Then open `http://127.0.0.1:3001`.

## Dual-Mode Execution
- **Native CLI Mode**: Automatically detects `meowsec.exe` via `MEOWSEC_EXE`, `<MEOWSEC_ROOT>\dist\MeowSec-Release\meowsec.exe`, `<MEOWSEC_ROOT>\build\Release\meowsec.exe`, or the **Engines & Config** view in the UI. Spawns `meowsec.exe` directly (`shell: false`), reading stdout JSON, stderr progress, and exit codes `0..6`.
- **Read-Only JS Bridge Fallback**: When `meowsec.exe` is not yet compiled on the machine, runs read-only forensic inspection directly on local files (producing MeowSec schema `1.1` / `1.0` JSON documents) and honestly reports fallback status in the header and Engines view.
