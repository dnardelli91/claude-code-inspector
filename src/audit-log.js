/**
 * AuditLog - Session recording and analysis
 */

const fs = require('fs');
const path = require('path');

class AuditLog {
  constructor(filepath) {
    this.filepath = filepath;
    this.events = [];
    this.summary = null;
  }

  async load() {
    if (!fs.existsSync(this.filepath)) {
      throw new Error(`Log file not found: ${this.filepath}`);
    }

    const content = fs.readFileSync(this.filepath, 'utf-8');
    const lines = content.split('\n').filter(Boolean);

    for (const line of lines) {
      try {
        const event = JSON.parse(line);
        this.events.push(event);
      } catch {
        // Try to parse as summary/end marker
        if (line.startsWith('{')) {
          try {
            this.summary = JSON.parse(line);
          } catch {}
        }
      }
    }

    return this;
  }

  getEvents(type = null) {
    if (type) {
      return this.events.filter(e => e.type === type);
    }
    return this.events;
  }

  summarize() {
    const toolCalls = this.events.filter(e => e.type === 'tool-call');
    const undercoverEvents = this.events.filter(e => e.type === 'undercover');
    const flagEvents = this.events.filter(e => e.type === 'flag-detected');

    const toolMap = {};
    for (const call of toolCalls) {
      toolMap[call.tool] = (toolMap[call.tool] || 0) + 1;
    }

    const toolBreakdown = Object.entries(toolMap)
      .map(([name, count]) => ({ name, count }))
      .sort((a, b) => b.count - a.count);

    const duration = this.summary?.endTime && this.summary?.startTime
      ? this.calcDuration(this.summary.startTime, this.summary.endTime)
      : 'unknown';

    return {
      totalToolCalls: toolCalls.length,
      blockedTools: toolCalls.filter(t => t.blocked).map(t => t.tool),
      fakedTools: toolCalls.filter(t => t.faked).map(t => t.tool),
      undercoverEvents,
      flagEvents,
      toolBreakdown,
      duration
    };
  }

  calcDuration(start, end) {
    const ms = new Date(end) - new Date(start);
    const secs = Math.floor(ms / 1000);
    const mins = Math.floor(secs / 60);
    if (mins > 0) return `${mins}m ${secs % 60}s`;
    return `${secs}s`;
  }

  export(format = 'json') {
    if (format === 'json') {
      return JSON.stringify({
        summary: this.summarize(),
        events: this.events
      }, null, 2);
    }
    if (format === 'csv') {
      const header = 'timestamp,type,tool,details\n';
      const rows = this.events.map(e =>
        `${e.timestamp},${e.type},${e.tool || ''},${JSON.stringify(e).replace(/,/g, ';')}`
      ).join('\n');
      return header + rows;
    }
    throw new Error(`Unsupported format: ${format}`);
  }
}

module.exports = { AuditLog };
