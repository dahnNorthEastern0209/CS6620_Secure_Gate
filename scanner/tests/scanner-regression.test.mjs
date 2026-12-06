import test from 'node:test';
import assert from 'node:assert/strict';
import { scanCode } from '../scanner.js';
import { readFileSync } from 'node:fs';

const cases = [
  ['Clean code',
    'const answer = 42;', null],

  ['Hardcoded secret',
    'const password = "demo-only";',
    'HARDCODED_SECRET'],

  ['Document writing',
    'document.write(userInput);', 'XSS'],

  ['Document line writing',
    'document.writeln(userInput);', 'XSS'],

  ['Dynamic HTML assignment',
    'element.innerHTML = userInput;', 'XSS'],

  ['React property',
    'const props = { dangerouslySetInnerHTML: value };',
    'XSS'],

  ['React attribute',
    '<div dangerouslySetInnerHTML={value} />',
    'XSS'],

  ['Dynamic evaluation',
    'eval(userInput);', 'INSECURE_FUNCTION'],

  ['Asynchronous execution',
    'exec(userInput);', 'INSECURE_FUNCTION'],

  ['Synchronous execution',
    'execSync(userInput);', 'INSECURE_FUNCTION'],

  ['Child process async',
    'child_process.exec(userInput);',
    'INSECURE_FUNCTION'],

  ['Child process sync',
    'child_process.execSync(userInput);',
    'INSECURE_FUNCTION'],

  ['Dynamic function',
    'new Function(userInput);',
    'INSECURE_FUNCTION'],

  ['Description variable',
    'const description = "Example";', null],

  ['Destination variable',
    'const destination = "output";', null],

  ['Weak DES encryption',
    'const algorithm = "DES";', 'WEAK_CRYPTO'],

  ['Weak RC4 encryption',
    'const algorithm = "RC4";', 'WEAK_CRYPTO'],

  ['Weak RC2 encryption',
    'const algorithm = "RC2";', 'WEAK_CRYPTO'],

  ['Weak Blowfish encryption',
    'const algorithm = "Blowfish";', 'WEAK_CRYPTO'],

  ['Weak hash',
    'crypto.createHash("md5");', 'WEAK_CRYPTO']
];

for (const [name, code, rule] of cases) {
  test(name, () => {
    const findings = scanCode(code, 'test.js');

    if (rule) {
      const severity =
        rule === 'WEAK_CRYPTO' ? 'MEDIUM' : 'HIGH';

      assert.ok(
        findings.some(f =>
          f.id === rule &&
          f.severity === severity
        ),
        `Expected ${severity} ${rule}`
      );
    } else {
      assert.equal(findings.length, 0);
    }
  });
}

const implementationFiles = [
  '../middleware/guards.js',
  '../routes/reports.js',
  '../scanner.js',
  '../server.js'
];

for (const file of implementationFiles) {
  test(`Implementation self-scan: ${file}`, () => {
    const source = readFileSync(
      new URL(file, import.meta.url),
      'utf8'
    );

    const findings = scanCode(source, file);

    const highFindings = findings.filter(
      f => f.severity === 'HIGH'
    );

    assert.equal(
      highFindings.length,
      0,
      `Unexpected HIGH findings in ${file}`
    );
  });
}