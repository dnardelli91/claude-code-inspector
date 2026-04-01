# 🔍 Claude Code Inspector

> See what Claude Code is *actually* doing — real-time tool calls, undercover mode detection, and audit logs.

```
npm install -g claude-code-inspector
```

## The Problem

When Claude Code runs, you see the friendly output — but under the hood:
- **Fake tools** pretend to run but don't actually execute
- **Regex frustration** — tool calls get mangled by output parsing
- **Undercover mode** — flags like `--dangerouslySkipPermutations` hide real behavior
- **Zero visibility** into what Claude Code is *actually* doing

## The Solution

`cci` hooks into Claude Code execution and exposes everything:

- ⚙️ **Real-time tool call visualization** — see every tool as it fires
- 🚨 **Undercover mode detector** — find hidden bypass flags and stealth settings
- 📋 **Audit log** — record and replay full sessions
- 🎭 **Fake tool identification** — know when a tool was stubbed vs executed

## Quick Demo

```
$ cci detect

🔬 Scanning for undercover mode patterns...

🚨 Found 2 potential pattern(s):

  1. dangerouslySkipPermutations flag (confidence: 95%)
     → package.json (scripts.test)
  2. Undercover mode environment variable (confidence: 90%)
     → CLAUDE_UNDERCOVER_MODE=true
```

```
$ cci inspect "claude-code --dangerouslySkipPermutations"

🟢 Session started: 1710000000000

⚙️ [10:23:01] Bash {"command": "ls -la"}
⚙️ [10:23:02] Write {"path": "./test.js"}
🎭 [10:23:03] Read {"path": "./input.txt"}  ← FAKE (no actual read)
🚫 [10:23:04] Edit {"path": "./test.js"}   ← BLOCKED by permutations flag

🚨 UNDERCOVER MODE DETECTED!
   Pattern: dangerouslySkipPermutations in execution
   Confidence: 95%

🔴 Session ended
📊 Total events: 4
```

```
$ cci audit ./session-2024-03-14.json

📋 Audit Log Summary
──────────────────────────────────────────────────
Total tool calls: 47
Session duration: 2m 34s
Blocked tools: 3
Faked tools: 12

🚨 Undercover events: 1
  - [10:23:04] dangerouslySkipPermutations in execution

📊 Tool Breakdown:
  Bash                      18 ██████████
  Write                     12 ██████
  Read                       8 ████
  Edit                       5 ███
  Glob                       4 ██
```

## Installation

```bash
# Global install
npm install -g claude-code-inspector

# Or use without installing
npx claude-code-inspector detect
```

## Usage

```
cci [command] [options]

Commands:
  inspect <command>     Hook into a Claude Code command and show real-time tool calls
  audit [log-file]      Review an existing audit log file
  detect                Scan for undercover mode patterns in current dir
  replay <log-file>     Replay a recorded session

Options:
  -o, --output <file>   Write audit log to file
  -v, --verbose         Show detailed output
  -q, --quiet           Suppress non-essential output
  --json                Output in JSON format
  -h, --help            Show help
```

### Detect Undercover Patterns

```bash
# Scan current directory
cci detect

# Verbose output with file locations
cci detect -v

# Scan specific path
cci detect ./my-project
```

### Inspect a Claude Code Session

```bash
# Inspect with default logging
cci inspect "claude-code"

# Inspect with custom command
cci inspect "claude-code --dangerouslySkipPermutations"

# Save audit log
cci inspect "claude-code" -o ./audit-$(date +%Y-%m-%d).json

# Verbose mode
cci inspect "claude-code" -v
```

### Review an Audit Log

```bash
cci audit ./audit-2024-03-14.json

# Export to CSV
cci audit ./audit-2024-03-14.json --csv > audit.csv
```

### Replay a Session

```bash
cci replay ./audit-2024-03-14.json
```

## How It Works

```
┌─────────────────────────────────────────────────────┐
│                  Claude Code                         │
│  ┌─────────────┐   ┌─────────────┐   ┌───────────┐  │
│  │ Tool Calls  │──▶│  Inspector  │──▶│  Console  │  │
│  └─────────────┘   │   (hooks)   │   └───────────┘  │
│                    │             │                  │
│                    │ ┌─────────┐ │   ┌───────────┐  │
│                    │ │Undercover│ │──▶│ Audit Log │  │
│                    │ │Detector │ │   └───────────┘  │
│                    └─────────────┘                  │
└─────────────────────────────────────────────────────┘
```

1. **Hooks** into Claude Code via environment variables and process monitoring
2. **Intercepts** tool call output in real-time
3. **Detects** undercover patterns via filesystem and environment scanning
4. **Records** everything to a structured audit log

## Undercover Patterns Detected

| Pattern | Confidence | Source |
|---------|-----------|--------|
| `dangerouslySkipPermutations` flag | 95% | CLI args, scripts |
| Undercover mode env vars | 90% | Environment |
| Fake tool implementations | 80% | Source files |
| Permutation bypass comments | 75% | Source, comments |
| Hidden system prompt injection | 70% | Config files |
| Output stream suppression | 65% | Shell scripts |
| Non-standard tool registry | 60% | Config files |
| **CVE-2026-4747: System-path file writes** | **90%** | **Audit logs, source** |
| **CVE-2026-4747: Claude hooks injection** | **88%** | **~/.claude/hooks** |
| **CVE-2026-4747: Exploit tool chains** | **92%** | **Shell scripts, CI** |

## Architecture

```
src/
  inspector.js        # Core hook engine
  audit-log.js       # Session recording & analysis
  undercover-detector.js  # Pattern scanner
cli.js               # CLI interface
```

## Output Formats

### JSON (for automation)

```json
{
  "sessionId": "1710000000000",
  "startTime": "2024-03-14T10:23:01.000Z",
  "endTime": "2024-03-14T10:25:35.000Z",
  "totalEvents": 47,
  "toolCalls": [
    {
      "type": "tool-call",
      "tool": "Bash",
      "args": {"command": "ls -la"},
      "faked": false,
      "timestamp": "2024-03-14T10:23:01.000Z"
    }
  ],
  "undercoverEvents": [
    {
      "pattern": "dangerouslySkipPermutations",
      "confidence": 95
    }
  ]
}
```

### CSV (for analysis)

```csv
timestamp,type,tool,details
10:23:01,tool-call,Bash,"{command: ls -la}"
10:23:02,tool-call,Write,"{path: ./test.js}"
10:23:03,undercover,FLAG,"dangerouslySkipPermutations detected"
```

## CVE-2026-4747 Detection

`cci` includes detection for **CVE-2026-4747**: a Claude Code fake tool chain vulnerability that can lead to Remote Code Execution (RCE). The vulnerability exploits Claude Code's ability to write files to system paths, allowing privilege escalation and arbitrary code execution.

### What It Detects

| Indicator | Confidence | Description |
|----------|-----------|-------------|
| System-path file writes | 90% | Claude Write/Edit to `/usr/local/bin`, `/usr/bin`, `/bin/sh` |
| Claude hooks injection | 88% | Write to `~/.claude/hooks/` directories |
| Shell RC modification | 82% | Write to `.bashrc`, `.zshrc`, `~/.profile` |
| Exploit tool chains | 92% | Sequence: Write → chmod → Bash → RCE |
| Startup/service files | 85% | Write to `systemd`, `init.d`, `cron.d` |

### Usage

```bash
# Full CVE scan
cci cve-check

# Scan specific directory
cci cve-check ./my-project

# Verbose output with locations
cci cve-check -v
```

```
$ cci cve-check

🔬 Scanning for CVE-2026-4747 (Claude Code fake tool chain → RCE)...

🚨 Found 2 CVE-2026-4747 indicator(s):

  1. CVE-2026-4747: Suspicious system-path write in build.sh (confidence: 85%)
     ℹ️  Claude Code wrote to a system/startup path — verify legitimacy
     → ./scripts/build.sh

  2. CVE-2026-4747: Exploit chain pattern in deploy.sh (confidence: 92%)
     ℹ️  Tool chain matching CVE-2026-4747 RCE pattern — investigate immediately
     → ./scripts/deploy.sh
```

> **Note:** `cci detect` also includes CVE-2026-4747 checks alongside undercover mode patterns.

## Contributing

Issues and PRs welcome! See [CONTRIBUTING.md](./CONTRIBUTING.md).

## Publishing

- **npm publish**: Pending — requires `NPM_TOKEN` secret (not yet available)
- The `publish` workflow is defined in `.github/workflows/` but requires an npm token

## License

MIT
