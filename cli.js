#!/usr/bin/env node
/**
 * Claude Code Behavior Inspector
 * CLI tool to visualize, audit, and detect hidden Claude Code behavior
 */

const { Inspector } = require('./src/inspector');
const { AuditLog } = require('./src/audit-log');
const { UndercoverDetector } = require('./src/undercover-detector');
const { EventEmitter } = require('events');

const args = process.argv.slice(2);

if (args.includes('--help') || args.includes('-h')) {
  console.log(`
🔍 Claude Code Behavior Inspector v1.0.0

USAGE
  cci [command] [options]

COMMANDS
  inspect <command>     Hook into a Claude Code command and show real-time tool calls
  audit [log-file]      Review an existing audit log file
  detect               Scan for undercover mode patterns in current dir
  cve-check            Scan for CVE-2026-4747 (Claude Code fake tool chain → RCE)
  replay <log-file>     Replay a recorded session

OPTIONS
  -o, --output <file>  Write audit log to file
  -v, --verbose        Show detailed output
  -q, --quiet          Suppress non-essential output
  --no-color           Disable colored output
  --json               Output in JSON format
  -h, --help           Show this help

EXAMPLES
  cci inspect "claude-code --dangerouslySkipPermutations"
  cci detect
  cci cve-check
  cci cve-check -v ./my-project
  cci audit ./session-2024-01-15.json
`);
  process.exit(0);
}

const command = args[0];
const rest = args.slice(1);

async function main() {
  switch (command) {
    case 'inspect':
      await runInspect(rest);
      break;
    case 'audit':
      await runAudit(rest);
      break;
    case 'detect':
      await runDetect(rest);
      break;
    case 'replay':
      await runReplay(rest);
      break;
    case 'cve-check':
      await runCveCheck(rest);
      break;
    default:
      // Default: interactive inspect
      console.log('🔍 Claude Code Behavior Inspector - Interactive Mode\n');
      await runDetect(['--interactive']);
  }
}

async function runInspect(args) {
  const outputIdx = args.indexOf('-o') !== -1 ? args.indexOf('-o') : args.indexOf('--output');
  const verbose = args.includes('-v') || args.includes('--verbose');
  const quiet = args.includes('-q') || args.includes('--quiet');
  const json = args.includes('--json');
  const outputFile = outputIdx !== -1 ? args[outputIdx + 1] : null;

  const inspector = new Inspector({ verbose, quiet, json, outputFile });

  // Find the Claude Code command
  const cmdIdx = args.findIndex(a => !a.startsWith('-'));
  const cmd = cmdIdx !== -1 ? args.slice(cmdIdx).join(' ') : 'claude-code';

  console.log(`🔍 Inspecting: ${cmd}\n`);
  inspector.on('tool-call', (data) => {
    const icon = data.blocked ? '🚫' : data.faked ? '🎭' : '⚙️';
    console.log(`${icon} [${data.timestamp}] ${data.tool}`);
    if (verbose && data.args) {
      console.log(`   Args: ${JSON.stringify(data.args, null, 2).split('\n').join('\n   ')}`);
    }
  });

  inspector.on('undercover', (data) => {
    console.log(`\n🚨 UNDERCOVER MODE DETECTED!`);
    console.log(`   Pattern: ${data.pattern}`);
    console.log(`   Confidence: ${data.confidence}%`);
  });

  await inspector.start(cmd);
}

async function runAudit(args) {
  const logFile = args.find(a => !a.startsWith('-'));
  if (!logFile) {
    console.error('❌ Please specify a log file: cci audit <log-file>');
    process.exit(1);
  }

  const audit = new AuditLog(logFile);
  await audit.load();

  const summary = audit.summarize();
  console.log('\n📋 Audit Log Summary');
  console.log('─'.repeat(50));
  console.log(`Total tool calls: ${summary.totalToolCalls}`);
  console.log(`Session duration: ${summary.duration}`);
  console.log(`Blocked tools: ${summary.blockedTools.length}`);
  console.log(`Faked tools: ${summary.fakedTools.length}`);

  if (summary.undercoverEvents.length > 0) {
    console.log(`\n🚨 Undercover events: ${summary.undercoverEvents.length}`);
    summary.undercoverEvents.forEach(e => {
      console.log(`  - [${e.timestamp}] ${e.pattern}`);
    });
  }

  if (summary.toolBreakdown.length > 0) {
    console.log('\n📊 Tool Breakdown:');
    summary.toolBreakdown.forEach(t => {
      const bar = '█'.repeat(Math.ceil(t.count / summary.totalToolCalls * 20));
      console.log(`  ${t.name.padEnd(25)} ${String(t.count).padStart(4)} ${bar}`);
    });
  }
}

async function runDetect(args) {
  const interactive = args.includes('--interactive');
  const verbose = args.includes('-v') || args.includes('--verbose');
  const cveOnly = args.includes('--cve-only');
  const detector = new UndercoverDetector({ verbose, interactive });

  console.log('🔬 Scanning for undercover mode patterns...\n');

  const results = cveOnly
    ? await detector.scanCVE(args.find(a => !a.startsWith('-')) || '.')
    : await detector.scan(args.find(a => !a.startsWith('-')) || '.');

  if (results.length === 0) {
    console.log('✅ No undercover patterns detected.');
  } else {
    console.log(`🚨 Found ${results.length} potential pattern(s):\n`);
    results.forEach((r, i) => {
      const cveTag = r.cve ? ` [${r.cve}]` : '';
      console.log(`  ${i + 1}. ${r.pattern}${cveTag} (confidence: ${r.confidence}%)`);
      if (verbose && r.locations) {
        r.locations.forEach(loc => console.log(`     → ${loc}`));
      }
    });
  }

  return results;
}

async function runCveCheck(args) {
  const verbose = args.includes('-v') || args.includes('--verbose');
  const target = args.find(a => !a.startsWith('-')) || '.';
  const detector = new UndercoverDetector({ verbose });

  console.log('🔬 Scanning for CVE-2026-4747 (Claude Code fake tool chain → RCE)...\n');
  console.log('CVE-2026-4747: Claude Code writing files that override system tools → RCE\n');

  const results = await detector.scanCVE(target);

  if (results.length === 0) {
    console.log('✅ No CVE-2026-4747 indicators detected.');
  } else {
    console.log(`🚨 Found ${results.length} CVE-2026-4747 indicator(s):\n`);
    results.forEach((r, i) => {
      console.log(`  ${i + 1}. ${r.pattern} (confidence: ${r.confidence}%)`);
      if (r.description) console.log(`     ℹ️  ${r.description}`);
      if (verbose && r.locations) {
        r.locations.forEach(loc => console.log(`     → ${loc}`));
      }
    });
  }

  return results;
}

async function runReplay(args) {
  const logFile = args.find(a => !a.startsWith('-'));
  if (!logFile) {
    console.error('❌ Please specify a log file: cci replay <log-file>');
    process.exit(1);
  }

  const audit = new AuditLog(logFile);
  await audit.load();

  const events = audit.getEvents();
  console.log(`▶ Replaying ${events.length} events from ${logFile}\n`);

  for (const event of events) {
    await new Promise(r => setTimeout(r, 100));
    const icon = event.type === 'tool-call' ? '⚙️' :
                 event.type === 'undercover' ? '🚨' : '📝';
    console.log(`${icon} [${event.timestamp}] ${JSON.stringify(event.data)}`);
  }
}

main().catch(err => {
  console.error('❌ Error:', err.message);
  process.exit(1);
});
