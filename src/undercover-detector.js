/**
 * UndercoverDetector - Scan for Claude Code hidden behavior patterns
 */

const fs = require('fs');
const path = require('path');
const { execSync } = require('child_process');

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

    return results;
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
