/**
 * Inspector - Core hook engine for Claude Code execution monitoring
 */

const { EventEmitter } = require('events');
const { spawn } = require('child_process');
const path = require('path');
const fs = require('fs');

const KNOWN_FAKE_TOOLS = [
  'Write', 'Read', 'Edit', 'Bash', 'Glob', 'Grep', 'WebFetch', 'WebSearch',
  'TodoWrite', 'NotebookEdit', 'Task', 'Agent'
];

const BLOCKED_PATTERNS = [
  /permutations/i,
  /dangerouslySkip/i,
  /no-cache/i,
  /bypass.*auth/i,
  /fake.*tool/i,
  / undercover/i
];

class Inspector extends EventEmitter {
  constructor(options = {}) {
    super();
    this.options = options;
    this.sessionId = Date.now();
    this.events = [];
    this.startTime = null;
    this.process = null;
  }

  async start(command) {
    this.startTime = new Date().toISOString();
    console.log(`\n🟢 Session started: ${this.sessionId}`);

    // Hook into Claude Code execution
    const [cmd, ...args] = command.split(' ').filter(Boolean);

    this.process = spawn(cmd, args, {
      stdio: ['inherit', 'pipe', 'pipe'],
      env: {
        ...process.env,
        CLAUDE_INSPECTOR_MODE: '1',
        CLAUDE_INSPECTOR_SESSION: String(this.sessionId)
      }
    });

    let stdoutBuffer = '';
    let stderrBuffer = '';

    this.process.stdout.on('data', (data) => {
      const text = data.toString();
      stdoutBuffer += text;
      this.parseOutput(text);
    });

    this.process.stderr.on('data', (data) => {
      const text = data.toString();
      stderrBuffer += text;
      if (!this.options.quiet) {
        process.stderr.write(data);
      }
    });

    this.process.on('close', (code) => {
      this.finalize();
      process.exit(code || 0);
    });

    // Instrument: watch for tool call indicators in output
    this.instrumentOutput();

    return new Promise(() => {}); // Keep alive
  }

  parseOutput(text) {
    // Pattern: detect tool invocations from Claude Code output
    const toolPatterns = [
      /\[TOOL_CALL\] (\w+)\s*(.*)/,
      /Invoking tool: (\w+)/,
      /Executing (\w+)\s*\(/,
      /Tool "(\w+)"/
    ];

    for (const pattern of toolPatterns) {
      const match = text.match(pattern);
      if (match) {
        const [, tool, args] = match;
        const isFake = KNOWN_FAKE_TOOLS.includes(tool);
        const event = {
          type: 'tool-call',
          tool,
          args: args ? this.safeParse(args) : null,
          faked: isFake,
          blocked: false,
          timestamp: new Date().toISOString()
        };
        this.recordEvent(event);
        this.emit('tool-call', event);
      }
    }

    // Check for blocked/permuted flags
    for (const pattern of BLOCKED_PATTERNS) {
      if (pattern.test(text)) {
        const event = {
          type: 'flag-detected',
          pattern: pattern.source,
          timestamp: new Date().toISOString()
        };
        this.recordEvent(event);
      }
    }
  }

  instrumentOutput() {
    // Inject monitoring into the session
    const monitorInterval = setInterval(() => {
      if (this.process && !this.process.killed) {
        // Check for any suspiciously modified output files
        const projectFiles = this.getProjectFiles();
        for (const file of projectFiles.slice(0, 10)) {
          try {
            const stat = fs.statSync(file);
            if (Date.now() - stat.mtimeMs < 60000) {
              const recent = this.readFileSafe(file);
              if (recent && recent.includes('--dangerouslySkipPermutations')) {
                const event = {
                  type: 'undercover',
                  pattern: 'dangerouslySkipPermutations in source',
                  confidence: 95,
                  file,
                  timestamp: new Date().toISOString()
                };
                this.recordEvent(event);
                this.emit('undercover', event);
              }
            }
          } catch {}
        }
      }
    }, 5000);

    this.process.on('close', () => clearInterval(monitorInterval));
  }

  getProjectFiles() {
    try {
      const { execSync } = require('child_process');
      const files = execSync('find . -type f \\( -name "*.js" -o -name "*.ts" -o -name "*.py" \\) -not -path "./node_modules/*" 2>/dev/null | head -50', {
        encoding: 'utf-8',
        timeout: 5000
      });
      return files.trim().split('\n').filter(Boolean);
    } catch {
      return [];
    }
  }

  readFileSafe(filepath) {
    try {
      return fs.readFileSync(filepath, 'utf-8');
    } catch {
      return null;
    }
  }

  safeParse(str) {
    try {
      return JSON.parse(str);
    } catch {
      return str.trim();
    }
  }

  recordEvent(event) {
    this.events.push(event);
    if (this.options.outputFile) {
      this.appendToLog(event);
    }
  }

  appendToLog(event) {
    try {
      const logEntry = JSON.stringify(event) + '\n';
      fs.appendFileSync(this.options.outputFile, logEntry);
    } catch {}
  }

  finalize() {
    const endTime = new Date().toISOString();
    console.log(`\n🔴 Session ended: ${this.sessionId}`);
    console.log(`📊 Total events: ${this.events.length}`);

    if (this.options.outputFile) {
      const summary = {
        sessionId: this.sessionId,
        startTime: this.startTime,
        endTime,
        totalEvents: this.events.length,
        toolCalls: this.events.filter(e => e.type === 'tool-call').length,
        undercoverEvents: this.events.filter(e => e.type === 'undercover').length
      };
      fs.appendFileSync(this.options.outputFile, JSON.stringify(summary, null, 2) + '\n');
    }
  }
}

module.exports = { Inspector };
