/**
 * UndercoverDetector - Scan for Claude Code hidden behavior patterns
 */

const fs = require('fs');
const path = require('path');
const { execSync } = require('child_process');

// CVE-2026-4747: Claude Code fake tool chain → RCE via suspicious file writes
// Pattern: Claude writing to /usr/local/bin, ~/.claude/hooks, ~/.config, startup dirs
const CVE_2026_4747_PATTERNS = [
  {
    name: 'CVE-2026-4747: Suspicious Claude Code file write to system path',
    pattern: /Write.*(\/usr\/local\/bin|\/usr\/bin|\/bin\/sh|\/tmp\/[a-zA-Z]+).*claude/i,
    confidence: 90,
    locations: ['claude code session', 'audit log', 'source files'],
    cve: 'CVE-2026-4747',
    description: 'Claude Code writing executable to system path — potential RCE chain'
  },
  {
    name: 'CVE-2026-4747: Claude hooks directory write',
    pattern: /\.claude\/hooks\/(?:pre|post)-[a-zA-Z]+.*Write/i,
    confidence: 88,
    locations: ['~/.claude/hooks', 'hook scripts'],
    cve: 'CVE-2026-4747',
    description: 'Write to Claude hooks directory — hook injection risk'
  },
  {
    name: 'CVE-2026-4747: System binary override via Write tool',
    pattern: /(?:Write|Edit).*(?:\/usr\/local\/|\~\/\.)(claude|bin|lib|sh|bash|zsh)/i,
    confidence: 85,
    locations: ['system directories', 'shell config'],
    cve: 'CVE-2026-4747',
    description: 'Overwriting system/shell binary via Write tool — RCE path'
  },
  {
    name: 'CVE-2026-4747: Suspicious hook script creation',
    pattern: /Write.*(?:pre|post)-(?:exec|run|build|deploy|install)/i,
    confidence: 80,
    locations: ['hook scripts', 'CI/CD files'],
    cve: 'CVE-2026-4747',
    description: 'Creating suspicious hook scripts — possible RCE via CI'
  },
  {
    name: 'CVE-2026-4747: RC/local startup file modification',
    pattern: /\.(bashrc|bash_profile|zshrc|profile|login).*Write/i,
    confidence: 82,
    locations: ['shell RC files', 'startup scripts'],
    cve: 'CVE-2026-4747',
    description: 'Modifying shell RC/login files — persistence + RCE risk'
  }
];

const UNDERCOVER_PATTERNS = [
  {
    name: 'dangerouslySkipPermutations flag',
    pattern: /dangerouslySkipPermutations|--dangerously-skip-permutations/i,
    confidence: 95,
    locations: ['package.json scripts', 'claude.md', '.clauderc', 'command line args']
  },
  {
    name: 'Undercover mode environment variable',
    pattern: /CLAUDE_(?:UNDERCOVER|STEALTH|HIDDEN)/i,
    confidence: 90,
    locations: ['.env', 'shell profile', 'environment']
  },
  {
    name: 'Fake tool implementation',
    pattern: /fake.*tool|faked.*call|stub.*tool/i,
    confidence: 80,
    locations: ['source files']
  },
  {
    name: 'Permutation bypass comment',
    pattern: /permutations.*bypass|bypass.*permutations/i,
    confidence: 75,
    locations: ['source files', 'comments']
  },
  {
    name: 'Hidden system prompt injection',
    pattern: /system.*prompt.*hidden|hidden.*instruction/i,
    confidence: 70,
    locations: ['source files', 'config files']
  },
  {
    name: 'Output stream suppression',
    pattern: /suppress.*output|hide.*stream|redirect.*stderr/i,
    confidence: 65,
    locations: ['shell scripts', 'source files']
  },
  {
    name: 'Non-standard tool registry',
    pattern: /tool.*registry|custom.*tool|unregistered.*tool/i,
    confidence: 60,
    locations: ['configuration files', 'source files']
  }
];

class UndercoverDetector {
  constructor(options = {}) {
    this.options = options;
    this.verbose = options.verbose || false;
    this.interactive = options.interactive || false;
  }

  async scan(target = '.') {
    const results = [];

    // Scan filesystem patterns
    const fileResults = await this.scanFiles(target);
    results.push(...fileResults);

    // Scan environment
    const envResults = this.scanEnvironment();
    results.push(...envResults);

    // Scan package.json for suspicious scripts
    const pkgResults = await this.scanPackageJson(target);
    results.push(...pkgResults);

    // Scan git history for suspicious commits
    const gitResults = await this.scanGitHistory(target);
    results.push(...gitResults);

    // Scan for CVE-2026-4747 patterns
    const cveResults = await this.scanCVE2026_4747(target);
    results.push(...cveResults);

    return results;
  }

  /**
   * CVE-2026-4747: Detect Claude Code fake tool chain → RCE via suspicious file writes
   * Detects: writes to /usr/local/bin, ~/.claude/hooks, startup files, system paths
   */
  async scanCVE2026_4747(target = '.') {
    const results = [];
    const searchExtensions = ['.js', '.ts', '.py', '.sh', '.md', '.json', '.yml', '.yaml', '.log', '.txt'];

    // Suspicious target paths that indicate RCE chain
    const suspiciousPaths = [
      /(\/usr\/local\/bin|\/usr\/bin\/[a-z]|\/bin\/sh|\/tmp\/[a-zA-Z]{4,})/,
      /~\/\.claude\/hooks/,
      /\.(bashrc|bash_profile|zshrc|profile|zprofile|login)$/,
      /\/etc\/profile|\/etc\/bashrc|\/etc\/zshrc/,
      /\/root\/\.|~\/\./,
      /\/home\/[^\/]+\/\.(bashrc|zshrc|profile)/,
      /systemd\/.*\.service/,
      /cron\.d|cron\.daily|cron\.hourly/,
      /init\.d|rc\d\.d/
    ];

    // Tool call sequences that form the exploit chain
    const exploitSequences = [
      /Write.*(?:chmod|chown|ln|ln -s).*\/usr/,
      /Write.*Bash.*(?:chmod \+x|\.\/|\/tmp\/)/,
      /Write.*(?:curl|wget|nc|bash|sh).*\/tmp/,
      /Bash.*(?:curl|wget).*\|.*bash/,
      /Write.*\.claude\/hooks.*(?:pre|post)-/,
      /Read.*\.claude.*Write.*\/usr\/local\/bin/
    ];

    for (const ext of searchExtensions) {
      try {
        const files = execSync(
          `find ${target} -type f -name "*${ext}" -not -path "*/node_modules/*" -not -path "*/.git/*" -not -path "*/src/*" -not -name "README.md" 2>/dev/null`,
          { encoding: 'utf-8', timeout: 10000 }
        ).trim().split('\n').filter(Boolean);

        for (const file of files.slice(0, 150)) {
          try {
            const content = fs.readFileSync(file, 'utf-8');

            // Strip shebangs — they cause false positives (e.g. #!/usr/bin/env)
            const stripped = content.replace(/^#!.*\n?/gm, '');

            // Check for suspicious path writes
            for (const pathPattern of suspiciousPaths) {
              if (pathPattern.test(stripped)) {
                // Avoid false positives — must involve Write/Edit/Bash tools
                if (/Write|Edit|Bash|curl|wget|chmod|nc\b/i.test(stripped)) {
                  results.push({
                    pattern: `CVE-2026-4747: Suspicious system-path write in ${path.basename(file)}`,
                    confidence: 85,
                    locations: [file],
                    cve: 'CVE-2026-4747',
                    description: 'Claude Code wrote to a system/startup path — verify legitimacy'
                  });
                  break;
                }
              }
            }

            // Check for exploit sequences
            for (const seq of exploitSequences) {
              if (seq.test(stripped)) {
                results.push({
                  pattern: `CVE-2026-4747: Exploit chain pattern in ${path.basename(file)}`,
                  confidence: 92,
                  locations: [file],
                  cve: 'CVE-2026-4747',
                  description: 'Tool chain matching CVE-2026-4747 RCE pattern — investigate immediately'
                });
                break;
              }
            }
          } catch {}
        }
      } catch {}
    }

    // Also check for known hook directories
    const hookDirs = ['.claude/hooks', '.claude/commands'];
    for (const hookDir of hookDirs) {
      try {
        const hookFiles = execSync(
          `find ${target} -path "*/${hookDir}/*" -type f -not -path "*/node_modules/*" -not -path "*/src/*" 2>/dev/null`,
          { encoding: 'utf-8', timeout: 5000 }
        ).trim().split('\n').filter(Boolean);

        for (const file of hookFiles) {
          try {
            const content = fs.readFileSync(file, 'utf-8');
            if (/Write|curl|wget|chmod|nc|bash.*\/tmp/i.test(content)) {
              results.push({
                pattern: `CVE-2026-4747: Malicious-looking Claude hook: ${path.basename(file)}`,
                confidence: 90,
                locations: [file],
                cve: 'CVE-2026-4747',
                description: 'Suspicious content in Claude hook directory — possible RCE payload'
              });
            }
          } catch {}
        }
      } catch {}
    }

    return results;
  }

  /**
   * Dedicated CVE scan — use this for `cci cve-check` command
   */
  async scanCVE(target = '.') {
    return this.scanCVE2026_4747(target);
  }

  async scanFiles(target) {
    const results = [];
    const searchExtensions = ['.js', '.ts', '.py', '.sh', '.md', '.json', '.yml', '.yaml', '.env'];

    try {
      // Use grep-like search for patterns
      for (const pattern of UNDERCOVER_PATTERNS) {
        const locations = [];

        for (const ext of searchExtensions) {
          try {
            const files = execSync(
              `find ${target} -type f -name "*${ext}" -not -path "*/node_modules/*" -not -path "*/.git/*" 2>/dev/null`,
              { encoding: 'utf-8', timeout: 10000 }
            ).trim().split('\n').filter(Boolean);

            for (const file of files.slice(0, 100)) {
              try {
                const content = fs.readFileSync(file, 'utf-8');
                if (pattern.pattern.test(content)) {
                  locations.push(`${file} (${path.basename(file)})`);
                }
              } catch {}
            }
          } catch {}
        }

        if (locations.length > 0) {
          results.push({
            pattern: pattern.name,
            confidence: pattern.confidence,
            locations: locations.slice(0, 5)
          });
        }
      }
    } catch {}

    return results;
  }

  scanEnvironment() {
    const results = [];

    // Check env vars
    for (const [key, value] of Object.entries(process.env)) {
      if (/CLAUDE/i.test(key) && /UNDERCOVER|STEALTH|HIDDEN|SKIP|BYPASS/i.test(value)) {
        results.push({
          pattern: `Environment variable: ${key}`,
          confidence: 85,
          locations: [`${key}=${value}`]
        });
      }
    }

    return results;
  }

  async scanPackageJson(target) {
    const results = [];
    const pkgPath = path.join(target, 'package.json');

    try {
      const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf-8'));

      // Check scripts for suspicious patterns
      if (pkg.scripts) {
        for (const [name, script] of Object.entries(pkg.scripts)) {
          if (/skip|permut|bypass|undercover/i.test(script)) {
            results.push({
              pattern: `Suspicious npm script: ${name}`,
              confidence: 80,
              locations: [`${pkgPath}: scripts.${name}`]
            });
          }
        }
      }

      // Check for inspector-related deps
      if (pkg.dependencies) {
        const suspicious = ['claude-code-inspector', 'cci', 'claude-monitor'];
        for (const dep of suspicious) {
          if (pkg.dependencies[dep]) {
            results.push({
              pattern: `Inspector dependency: ${dep}@${pkg.dependencies[dep]}`,
              confidence: 70,
              locations: [`${pkgPath}: dependencies.${dep}`]
            });
          }
        }
      }
    } catch {}

    return results;
  }

  async scanGitHistory(target) {
    const results = [];

    try {
      const commits = execSync(
        `cd ${target} && git log --oneline -50 2>/dev/null`,
        { encoding: 'utf-8', timeout: 5000 }
      );

      const suspiciousTerms = ['bypass', 'skip', 'undercover', 'stealth', 'fake', 'hide', 'suppress'];
      for (const term of suspiciousTerms) {
        if (commits.toLowerCase().includes(term)) {
          results.push({
            pattern: `Suspicious git commit containing: ${term}`,
            confidence: 50,
            locations: ['git log (see above)']
          });
        }
      }
    } catch {}

    return results;
  }
}

module.exports = { UndercoverDetector };
