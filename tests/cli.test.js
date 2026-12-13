import { pathToFileURL } from 'node:url';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync, spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, '..');
const CLI_PATH = path.join(ROOT_DIR, 'src', 'cli.js');
const PKG_VERSION = JSON.parse(fs.readFileSync(path.join(ROOT_DIR, 'package.json'), 'utf8')).version;

function runCli(args, options = {}) {
  const env = { ...process.env };
  delete env.PQ_SEAL_PASSPHRASE;
  if (options.env) Object.assign(env, options.env);

  return spawnSync(process.execPath, [CLI_PATH, ...args], {
    cwd: options.cwd,
    input: options.input,
    encoding: 'utf8',
    env,
  });
}

function writePassFile(dir, name, content, mode = 0o600) {
  const p = path.join(dir, name);
  fs.writeFileSync(p, content, { encoding: 'utf8', mode });
  if (process.platform !== 'win32') {
    fs.chmodSync(p, mode);
  }
  return p;
}

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pq-seal-cli-test-'));

try {
  console.log('Running pq-seal CLI security hardening & M-of-N tests...');

  // 1. --version and --help
  {
    const vRes = runCli(['--version'], { cwd: tmpDir });
    assert.equal(vRes.status, 0);
    assert.equal(vRes.stdout.trim(), `pq-seal v${PKG_VERSION}`);

    const hRes = runCli(['--help'], { cwd: tmpDir });
    assert.equal(hRes.status, 0);
    assert.match(hRes.stdout, /--passphrase-file/);
    assert.match(hRes.stdout, /pq-seal decrypt .*--verify.*--max-age.*--min-signed-at/);
    assert.match(hRes.stdout, /pq-seal verify .*--max-age.*--min-signed-at/);
    assert.match(hRes.stdout, /pq-seal run .*--verify.*--only.*--no-override.*--allow-dangerous-env/);
    console.log('[PASS] CLI 1: --version and --help output verified');
  }

  // 2. --passphrase-file validation (spaces preserved, single trailing newline stripped, empty/conflict/perms rejected)
  {
    const spacedPass = '  Alice Secret With Spaces!  ';
    const alicePassFile = writePassFile(tmpDir, 'alice.pass', `${spacedPass}\r\n`);
    const trimmedPassFile = writePassFile(tmpDir, 'alice-trimmed.pass', `${spacedPass.trim()}\n`);
    const emptyPassFile = writePassFile(tmpDir, 'empty.pass', '\n');

    const conflictRes = runCli(
      ['keygen', 'conflict', '--passphrase', 'abc', '--passphrase-file', alicePassFile],
      { cwd: tmpDir }
    );
    assert.notEqual(conflictRes.status, 0);
    assert.match(conflictRes.stderr, /Cannot specify both/);

    const emptyRes = runCli(['keygen', 'emptytest', '--passphrase-file', emptyPassFile], { cwd: tmpDir });
    assert.notEqual(emptyRes.status, 0);
    assert.match(emptyRes.stderr, /is empty/);

    if (process.platform !== 'win32') {
      const insecurePassFile = writePassFile(tmpDir, 'insecure.pass', 'TopSecretValue999\n', 0o644);
      const permRes = runCli(['keygen', 'permtest', '--passphrase-file', insecurePassFile], { cwd: tmpDir });
      assert.notEqual(permRes.status, 0);
      assert.match(permRes.stderr, /Insecure permissions/);
      assert.ok(!permRes.stderr.includes('TopSecretValue999'), 'Passphrase content leaked in error message');
    }

    const kgAlice = runCli(['keygen', 'alice', '--passphrase-file', alicePassFile], { cwd: tmpDir });
    assert.equal(kgAlice.status, 0, kgAlice.stderr);

    if (process.platform !== 'win32') {
      const privMode = fs.statSync(path.join(tmpDir, 'alice.priv.json')).mode & 0o777;
      assert.equal(privMode, 0o600, `Expected 0600 on private key, got 0${privMode.toString(8)}`);
    }

    fs.writeFileSync(path.join(tmpDir, 'tiny.txt'), 'space-check-data');
    const encRes = runCli(['encrypt', 'tiny.txt', 'alice.pub.json', 'tiny.pqseal'], { cwd: tmpDir });
    assert.equal(encRes.status, 0, encRes.stderr);

    const decWrong = runCli(
      ['decrypt', 'tiny.pqseal', 'alice.priv.json', 'tiny-wrong.txt', '--passphrase-file', trimmedPassFile],
      { cwd: tmpDir }
    );
    assert.notEqual(decWrong.status, 0, 'Trimmed passphrase should fail when original had spaces');
    assert.ok(!decWrong.stderr.includes(spacedPass.trim()), 'Passphrase leaked in stderr');

    const decRight = runCli(
      ['decrypt', 'tiny.pqseal', 'alice.priv.json', 'tiny-ok.txt', '--passphrase-file', alicePassFile],
      { cwd: tmpDir }
    );
    assert.equal(decRight.status, 0, decRight.stderr);
    assert.equal(fs.readFileSync(path.join(tmpDir, 'tiny-ok.txt'), 'utf8'), 'space-check-data');

    console.log('[PASS] CLI 2: --passphrase-file preserves spaces, checks permissions & never leaks secrets');
  }

  // 3. Keygen overwrite protection & no partial files left behind
  {
    const bobPassFile = writePassFile(tmpDir, 'bob.pass', 'BobPass#2026\n');
    const originalAlicePriv = fs.readFileSync(path.join(tmpDir, 'alice.priv.json'), 'utf8');

    const overwriteRes = runCli(['keygen', 'alice', '--passphrase-file', bobPassFile], { cwd: tmpDir });
    assert.notEqual(overwriteRes.status, 0);
    assert.match(overwriteRes.stderr, /Refusing to overwrite/);
    assert.equal(fs.readFileSync(path.join(tmpDir, 'alice.priv.json'), 'utf8'), originalAlicePriv);

    fs.writeFileSync(path.join(tmpDir, 'orphan.pub.json'), '{}');
    const orphanRes = runCli(['keygen', 'orphan', '--passphrase-file', bobPassFile], { cwd: tmpDir });
    assert.notEqual(orphanRes.status, 0);
    assert.equal(fs.existsSync(path.join(tmpDir, 'orphan.priv.json')), false, 'Orphaned private key must not be created');

    const signRes1 = runCli(['keygen-sign', 'relsigner', '--passphrase-file', bobPassFile], { cwd: tmpDir });
    assert.equal(signRes1.status, 0, signRes1.stderr);
    const signRes2 = runCli(['keygen-sign', 'relsigner', '--passphrase-file', bobPassFile], { cwd: tmpDir });
    assert.notEqual(signRes2.status, 0);
    assert.match(signRes2.stderr, /Refusing to overwrite/);

    console.log('[PASS] CLI 3: keygen & keygen-sign block overwrites and prevent orphaned files');
  }

  // 4. Full 2-of-3 M-of-N workflow with 3 custodians and 3 distinct passphrases
  {
    const alicePassFile = path.join(tmpDir, 'alice.pass');
    const bobPassFile = path.join(tmpDir, 'bob.pass');
    const charliePassFile = writePassFile(tmpDir, 'charlie.pass', 'CharliePass$2026\n');
    const davePassFile = writePassFile(tmpDir, 'dave.pass', 'DavePass%2026\n');

    assert.equal(runCli(['keygen', 'bob', '--passphrase-file', bobPassFile], { cwd: tmpDir }).status, 0);
    assert.equal(runCli(['keygen', 'charlie', '--passphrase-file', charliePassFile], { cwd: tmpDir }).status, 0);
    assert.equal(runCli(['keygen', 'dave', '--passphrase-file', davePassFile], { cwd: tmpDir }).status, 0);

    const payload = 'TOP-SECRET-THRESHOLD-VAULT-DATA-2026\n'.repeat(200);
    fs.writeFileSync(path.join(tmpDir, 'vault.bin'), payload);

    const sealRes = runCli(
      ['encrypt', 'vault.bin', 'alice.pub.json,bob.pub.json,charlie.pub.json', 'vault.pqseal', '--threshold', '2'],
      { cwd: tmpDir }
    );
    assert.equal(sealRes.status, 0, sealRes.stderr);

    const failOne = runCli(
      ['decrypt', 'vault.pqseal', 'alice.priv.json', 'vault-fail.bin', '--passphrase-file', alicePassFile],
      { cwd: tmpDir }
    );
    assert.notEqual(failOne.status, 0);
    assert.match(failOne.stderr, /Threshold requires at least 2 of 3/);
    assert.equal(fs.existsSync(path.join(tmpDir, 'vault-fail.bin')), false);

    const okTwo = runCli(
      [
        'decrypt',
        'vault.pqseal',
        'alice.priv.json,charlie.priv.json',
        'vault-ok.bin',
        '--passphrase-file',
        `${alicePassFile},${charliePassFile}`,
      ],
      { cwd: tmpDir }
    );
    assert.equal(okTwo.status, 0, okTwo.stderr);
    assert.equal(fs.readFileSync(path.join(tmpDir, 'vault-ok.bin'), 'utf8'), payload);

    if (process.platform !== 'win32') {
      const decMode = fs.statSync(path.join(tmpDir, 'vault-ok.bin')).mode & 0o777;
      assert.equal(decMode, 0o600, `Expected 0600 on decrypted output, got 0${decMode.toString(8)}`);
    }

    const rotRes = runCli(
      [
        'rotate',
        'vault.pqseal',
        'alice.priv.json,bob.priv.json',
        'alice.pub.json,charlie.pub.json,dave.pub.json',
        '--threshold',
        '2',
        '--passphrase-file',
        `${alicePassFile},${bobPassFile}`,
        '--in-place',
      ],
      { cwd: tmpDir }
    );
    assert.equal(rotRes.status, 0, rotRes.stderr);

    if (process.platform !== 'win32') {
      const rotMode = fs.statSync(path.join(tmpDir, 'vault.pqseal')).mode & 0o777;
      assert.equal(rotMode, 0o600, `Expected 0600 on rotated archive, got 0${rotMode.toString(8)}`);
    }

    const revokedRes = runCli(
      [
        'decrypt',
        'vault.pqseal',
        'alice.priv.json,bob.priv.json',
        'vault-revoked.bin',
        '--passphrase-file',
        `${alicePassFile},${bobPassFile}`,
      ],
      { cwd: tmpDir }
    );
    assert.notEqual(revokedRes.status, 0);

    const newCustRes = runCli(
      [
        'decrypt',
        'vault.pqseal',
        'charlie.priv.json,dave.priv.json',
        'vault-rotated.bin',
        '--passphrase-file',
        `${charliePassFile},${davePassFile}`,
      ],
      { cwd: tmpDir }
    );
    assert.equal(newCustRes.status, 0, newCustRes.stderr);
    assert.equal(fs.readFileSync(path.join(tmpDir, 'vault-rotated.bin'), 'utf8'), payload);

    console.log('[PASS] CLI 4: 2-of-3 threshold encrypt, decrypt, insufficient-key rejection & rotate verified');
  }

  // 5. Piped/interactive stdin passphrases (single & multi-custodian) never echoed to stdout/stderr
  {
    const pipedSecretA = 'HiddenStdinSecretA!42';
    const pipedSecretB = 'HiddenStdinSecretB!99';

    const kgA = runCli(['keygen', 'pipedA'], { cwd: tmpDir, input: `${pipedSecretA}\n` });
    assert.equal(kgA.status, 0, kgA.stderr);
    assert.ok(!kgA.stdout.includes(pipedSecretA) && !kgA.stderr.includes(pipedSecretA));

    const kgB = runCli(['keygen', 'pipedB'], { cwd: tmpDir, input: `${pipedSecretB}\n` });
    assert.equal(kgB.status, 0, kgB.stderr);

    fs.writeFileSync(path.join(tmpDir, 'app.env'), 'DB_PASS=super_secret_env\n');
    const sealEnv = runCli(
      ['seal-env', 'app.env', 'pipedA.pub.json,pipedB.pub.json', 'app.env.pqseal', '--threshold', '2'],
      { cwd: tmpDir }
    );
    assert.equal(sealEnv.status, 0, sealEnv.stderr);

    const unsealEnv = runCli(
      ['unseal-env', 'app.env.pqseal', 'pipedA.priv.json,pipedB.priv.json', 'app.restored.env'],
      { cwd: tmpDir, input: `${pipedSecretA}\n${pipedSecretB}\n` }
    );
    assert.equal(unsealEnv.status, 0, unsealEnv.stderr);
    assert.ok(!unsealEnv.stdout.includes(pipedSecretA) && !unsealEnv.stderr.includes(pipedSecretA));
    assert.ok(!unsealEnv.stdout.includes(pipedSecretB) && !unsealEnv.stderr.includes(pipedSecretB));
    assert.equal(fs.readFileSync(path.join(tmpDir, 'app.restored.env'), 'utf8'), 'DB_PASS=super_secret_env\n');

    console.log('[PASS] CLI 5: Interactive/piped multi-custodian passphrases work without echoing secrets');
  }

  // 6. Interactive TTY passphrase confirmation on keygen & keygen-sign
  await (async () => {
    const cliUrl = pathToFileURL(CLI_PATH).href;
    const ttyLoader = [
      "Object.defineProperty(process.stdin, 'isTTY', { value: true, configurable: true });",
      "process.stdin.setRawMode = () => {};",
      "const targetUrl = process.argv[1];",
      "process.argv = [process.execPath, targetUrl, ...process.argv.slice(2)];",
      "import(targetUrl).catch((err) => { console.error(err); process.exit(1); });",
    ].join(' ');

    function runTtyCli(args, answers = []) {
      return new Promise((resolve, reject) => {
        const child = spawn(process.execPath, ['-e', ttyLoader, cliUrl, ...args], {
          cwd: tmpDir,
          stdio: ['pipe', 'pipe', 'pipe'],
          env: { ...process.env, PQ_SEAL_PASSPHRASE: '' },
        });
        let stdout = '';
        let stderr = '';
        let answered = 0;
        let seenFirst = false;
        let seenConfirm = false;

        const timer = setTimeout(() => {
          child.kill();
          reject(new Error(`runTtyCli timed out for args [${args.join(' ')}]. stderr: ${stderr}`));
        }, 15000);

        const sendNext = () => {
          child.stdin.write(answers[answered++] + '\n');
          if (answered >= answers.length) child.stdin.end();
        };

        if (answers.length === 0) child.stdin.end();

        child.stdout.on('data', (d) => { stdout += d.toString('utf8'); });
        child.stderr.on('data', (d) => {
          stderr += d.toString('utf8');
          if (!seenFirst && /Enter passphrase/i.test(stderr) && answered < answers.length) {
            seenFirst = true;
            sendNext();
          } else if (!seenConfirm && /Confirm passphrase/i.test(stderr) && answered < answers.length) {
            seenConfirm = true;
            sendNext();
          }
        });
        child.once('error', (err) => { clearTimeout(timer); reject(err); });
        child.once('close', (status) => { clearTimeout(timer); resolve({ status, stdout, stderr, seenConfirm }); });
      });
    }

    const secret = 'TtyConfirmedSecret!2026';

    // keygen: matching confirmation succeeds & never echoes secret
    const okKem = await runTtyCli(['keygen', 'ttyOk'], [secret, secret]);
    assert.equal(okKem.status, 0, okKem.stderr);
    assert.equal(okKem.seenConfirm, true, 'keygen must prompt for confirmation on TTY');
    assert.ok(!okKem.stdout.includes(secret) && !okKem.stderr.includes(secret));
    assert.equal(fs.existsSync(path.join(tmpDir, 'ttyOk.priv.json')), true);

    // keygen: mismatched confirmation fails & writes no files
    const badKem = await runTtyCli(['keygen', 'ttyMismatch'], [secret, 'DifferentPass!999']);
    assert.notEqual(badKem.status, 0);
    assert.match(badKem.stderr, /Passphrases do not match/i);
    assert.equal(fs.existsSync(path.join(tmpDir, 'ttyMismatch.pub.json')), false);
    assert.equal(fs.existsSync(path.join(tmpDir, 'ttyMismatch.priv.json')), false);

    // keygen: short passphrase fails before asking for confirmation
    const shortKem = await runTtyCli(['keygen', 'ttyShort'], ['short']);
    assert.notEqual(shortKem.status, 0);
    assert.equal(shortKem.seenConfirm, false, 'short passphrase should fail before confirmation prompt');
    assert.match(shortKem.stderr, /at least 8 characters/i);

    // keygen-sign: matching succeeds & mismatched fails cleanly
    const okSign = await runTtyCli(['keygen-sign', 'ttySignOk'], [secret, secret]);
    assert.equal(okSign.status, 0, okSign.stderr);
    assert.equal(okSign.seenConfirm, true, 'keygen-sign must prompt for confirmation on TTY');
    assert.equal(fs.existsSync(path.join(tmpDir, 'ttySignOk.sign.priv.json')), true);

    const badSign = await runTtyCli(['keygen-sign', 'ttySignBad'], [secret, 'WrongConfirm!99']);
    assert.notEqual(badSign.status, 0);
    assert.match(badSign.stderr, /Passphrases do not match/i);
    assert.equal(fs.existsSync(path.join(tmpDir, 'ttySignBad.sign.pub.json')), false);
    assert.equal(fs.existsSync(path.join(tmpDir, 'ttySignBad.sign.priv.json')), false);

    // Non-interactive --passphrase-file on TTY must NOT prompt for confirmation
    const ttyPassFile = path.join(tmpDir, 'tty-pass.txt');
    fs.writeFileSync(ttyPassFile, `${secret}\n`, { mode: 0o600 });
    const fileOnTty = await runTtyCli(['keygen', 'ttyFromFile', '--passphrase-file', ttyPassFile], []);
    assert.equal(fileOnTty.status, 0, fileOnTty.stderr);
    assert.equal(fileOnTty.seenConfirm, false);

    console.log('[PASS] CLI 6: Interactive TTY passphrase confirmation verified for keygen & keygen-sign');
  })();

  // 7. Missing arguments print a short specific error + hint (not full help screen)
  {
    const cases = [
      { args: ['encrypt', 'a.txt'], expectMissing: /Missing <pubKeys> for encrypt/ },
      { args: ['encrypt', 'a.txt', 'k.pub.json'], expectMissing: /Missing <output> for encrypt/ },
      { args: ['decrypt'], expectMissing: /Missing <input> for decrypt/ },
      { args: ['rotate', 'a.pqseal', 'old.priv.json', 'new.pub.json'], expectMissing: /Missing <output> \(or --in-place\) for rotate/ },
      { args: ['seal-env', '.env'], expectMissing: /Missing <pubKeys> for seal-env/ },
      { args: ['verify', 'a.bin', 'a.pqsig'], expectMissing: /Missing <signPubKey> for verify/ },
      { args: ['fingerprint'], expectMissing: /Missing <pubKeys> for fingerprint/ },
      { args: ['inspect'], expectMissing: /Missing <input> for inspect/ },
      { args: ['unwrap-share', 'a.pqseal', 'a.priv.json'], expectMissing: /Missing <out\.pqshare> for unwrap-share/ },
      { args: ['combine', 'a.pqseal'], expectMissing: /Missing <shares> for combine/ },
      { args: ['run', '.env.pqseal', 'a.priv.json'], expectMissing: /Missing -- <cmd> for run/ },
    ];

    for (const c of cases) {
      const res = runCli(c.args, { cwd: tmpDir });
      assert.equal(res.status, 1, `Expected exit code 1 for [${c.args.join(' ')}]`);
      assert.match(res.stderr, c.expectMissing);
      assert.match(res.stderr, /Usage: pq-seal /);
      assert.match(res.stderr, /pq-seal --help/);
      assert.ok(!res.stdout.includes('Post-Quantum Threshold Secret Sealing'), 'must not print full help to stdout');
      assert.ok(!res.stderr.includes('Post-Quantum Threshold Secret Sealing'), 'must not print full help to stderr');
    }

    console.log('[PASS] CLI 7: Missing arguments emit short specific errors with --help hint');
  }

  // 8. .pqshare files end with a single LF trailing newline and remain valid for combine
  {
    const plainPath = path.join(tmpDir, 'share-nl-in.txt');
    const sealedPath = path.join(tmpDir, 'share-nl.pqseal');
    const sharePath = path.join(tmpDir, 'share-nl.pqshare');
    const outPath = path.join(tmpDir, 'share-nl-out.txt');
    const passFile = path.join(tmpDir, 'tty-pass.txt');

    fs.writeFileSync(plainPath, 'trailing-newline-check');
    const encRes = runCli(['encrypt', plainPath, 'ttyOk.pub.json', sealedPath], { cwd: tmpDir });
    assert.equal(encRes.status, 0, encRes.stderr);

    const unwrapRes = runCli(
      ['unwrap-share', sealedPath, 'ttyOk.priv.json', sharePath, '--passphrase-file', passFile],
      { cwd: tmpDir }
    );
    assert.equal(unwrapRes.status, 0, unwrapRes.stderr);

    const rawShare = fs.readFileSync(sharePath, 'utf8');
    assert.ok(rawShare.endsWith('\n'), '.pqshare must end with a trailing newline');
    assert.ok(!rawShare.endsWith('\r\n'), '.pqshare must use LF line ending');
    assert.ok(!rawShare.endsWith('\n\n'), '.pqshare must have only a single trailing newline');
    const parsedShare = JSON.parse(rawShare);
    assert.equal(parsedShare.custodianId, 'ttyOk');

    const combineRes = runCli(['combine', sealedPath, sharePath, outPath], { cwd: tmpDir });
    assert.equal(combineRes.status, 0, combineRes.stderr);
    assert.equal(fs.readFileSync(outPath, 'utf8'), 'trailing-newline-check');

    console.log('[PASS] CLI 8: .pqshare files end with a single LF trailing newline and combine cleanly');
  }

  // 9. Repeatable flags (-k/--key, -s/--share, --old-key/--new-key, --passphrase-file, --expect-fp, --only)
  {
    const passA = path.join(tmpDir, 'rep-a.pass');
    const passB = path.join(tmpDir, 'rep-b.pass');
    const passC = path.join(tmpDir, 'rep-c.pass');
    fs.writeFileSync(passA, 'RepeatPassA!2026\n', { mode: 0o600 });
    fs.writeFileSync(passB, 'RepeatPassB!2026\n', { mode: 0o600 });
    fs.writeFileSync(passC, 'RepeatPassC!2026\n', { mode: 0o600 });

    assert.equal(runCli(['keygen', 'repA', '--passphrase-file', passA], { cwd: tmpDir }).status, 0);
    assert.equal(runCli(['keygen', 'repB', '--passphrase-file', passB], { cwd: tmpDir }).status, 0);
    assert.equal(runCli(['keygen', 'repC', '--passphrase-file', passC], { cwd: tmpDir }).status, 0);

    // fingerprint with repeated -k
    const fpRes = runCli(['fingerprint', '-k', 'repA.pub.json', '-k', 'repB.pub.json', '--json'], { cwd: tmpDir });
    assert.equal(fpRes.status, 0, fpRes.stderr);
    const fps = JSON.parse(fpRes.stdout);
    assert.equal(fps.length, 2);

    // encrypt & decrypt with repeated -k, --expect-fp, and --passphrase-file
    const repIn = path.join(tmpDir, 'rep-in.txt');
    const repSealed = path.join(tmpDir, 'rep.pqseal');
    const repOut = path.join(tmpDir, 'rep-out.txt');
    fs.writeFileSync(repIn, 'repeatable-flags-payload');

    const encRep = runCli(
      [
        'encrypt', repIn, repSealed,
        '-k', 'repA.pub.json', '-k', 'repB.pub.json',
        '--expect-fp', fps[0].hex, '--expect-fp', fps[1].hex,
        '--threshold', '2',
      ],
      { cwd: tmpDir }
    );
    assert.equal(encRep.status, 0, encRep.stderr);

    const decRep = runCli(
      [
        'decrypt', repSealed, repOut,
        '-k', 'repA.priv.json', '--key', 'repB.priv.json',
        '--passphrase-file', passA, '--passphrase-file', passB,
      ],
      { cwd: tmpDir }
    );
    assert.equal(decRep.status, 0, decRep.stderr);
    assert.equal(fs.readFileSync(repOut, 'utf8'), 'repeatable-flags-payload');

    // Reject mixing positional keys with -k
    const mixRes = runCli(['encrypt', repIn, 'repA.pub.json', repSealed, '-k', 'repB.pub.json'], { cwd: tmpDir });
    assert.equal(mixRes.status, 1);
    assert.match(mixRes.stderr, /Cannot specify both positional/i);

    // rotate with --old-key and --new-key
    const repRotated = path.join(tmpDir, 'rep-rot.pqseal');
    const rotRep = runCli(
      [
        'rotate', repSealed, repRotated,
        '--old-key', 'repA.priv.json', '--old-key', 'repB.priv.json',
        '--new-key', 'repB.pub.json', '--new-key', 'repC.pub.json',
        '--passphrase-file', passA, '--passphrase-file', passB,
        '--threshold', '2',
      ],
      { cwd: tmpDir }
    );
    assert.equal(rotRep.status, 0, rotRep.stderr);

    // combine with repeated -s / --share
    const shB = path.join(tmpDir, 'repB.pqshare');
    const shC = path.join(tmpDir, 'repC.pqshare');
    const combOut = path.join(tmpDir, 'rep-comb.txt');
    assert.equal(runCli(['unwrap-share', repRotated, 'repB.priv.json', shB, '--passphrase-file', passB], { cwd: tmpDir }).status, 0);
    assert.equal(runCli(['unwrap-share', repRotated, 'repC.priv.json', shC, '--passphrase-file', passC], { cwd: tmpDir }).status, 0);
    const combRes = runCli(['combine', repRotated, combOut, '-s', shB, '--share', shC], { cwd: tmpDir });
    assert.equal(combRes.status, 0, combRes.stderr);
    assert.equal(fs.readFileSync(combOut, 'utf8'), 'repeatable-flags-payload');

    // seal-env & run with repeated -k, --passphrase-file, and --only
    const envIn = path.join(tmpDir, 'rep.env');
    const envSealed = path.join(tmpDir, 'rep.env.pqseal');
    fs.writeFileSync(envIn, 'ONE=111\nTWO=222\nTHREE=333\n');
    const sealEnvRep = runCli(
      ['seal-env', envIn, envSealed, '-k', 'repA.pub.json', '-k', 'repB.pub.json', '--threshold', '2'],
      { cwd: tmpDir }
    );
    assert.equal(sealEnvRep.status, 0, sealEnvRep.stderr);

    const runRep = runCli(
      [
        'run', envSealed,
        '-k', 'repA.priv.json', '-k', 'repB.priv.json',
        '--passphrase-file', passA, '--passphrase-file', passB,
        '--only', 'ONE', '--only', 'THREE',
        '--', process.execPath, '-e', 'console.log([process.env.ONE, process.env.TWO || "NONE", process.env.THREE].join(","))',
      ],
      { cwd: tmpDir }
    );
    assert.equal(runRep.status, 0, runRep.stderr);
    assert.equal(runRep.stdout.trim(), '111,NONE,333');

    // Help mentions PowerShell quoting
    const helpRes = runCli(['--help'], { cwd: tmpDir });
    assert.match(helpRes.stdout, /PowerShell/i);
    assert.match(helpRes.stdout, /"--"/);

    console.log('[PASS] CLI 9: Repeatable flags (-k, -s, --old-key, --new-key, --passphrase-file, --expect-fp, --only) verified');
  }

  // 10. File existence checked BEFORE passphrase prompts or scrypt
  {
    const missingIn = path.join(tmpDir, 'does-not-exist.pqseal');
    const missingOut = path.join(tmpDir, 'should-not-be-created.out');

    // Generate a signing key once for the sign pre-check
    const signPassFile = path.join(tmpDir, 'precheck-sign.pass');
    fs.writeFileSync(signPassFile, 'SignPrecheck!2026\n', { mode: 0o600 });
    assert.equal(runCli(['keygen-sign', 'preSign', '--passphrase-file', signPassFile], { cwd: tmpDir }).status, 0);

    const missingInputCases = [
      ['decrypt', missingIn, 'ttyOk.priv.json', missingOut],
      ['rotate', missingIn, 'ttyOk.priv.json', 'ttyOk.pub.json', missingOut],
      ['unseal-env', missingIn, 'ttyOk.priv.json', missingOut],
      ['rotate-env', missingIn, 'ttyOk.priv.json', 'ttyOk.pub.json', missingOut],
      ['sign', missingIn, 'preSign.sign.priv.json'],
      ['unwrap-share', missingIn, 'ttyOk.priv.json', missingOut],
      ['verify-share', missingIn, 'ttyOk.priv.json'],
      ['run', missingIn, 'ttyOk.priv.json', '--', process.execPath, '-e', 'console.log(1)'],
    ];

    for (const args of missingInputCases) {
      // No passphrase-file, no env passphrase, empty stdin -> would fail on prompt/scrypt if not pre-checked
      const res = runCli(args, { cwd: tmpDir, input: '' });
      assert.equal(res.status, 1, `Expected failure for ${args[0]}`);
      assert.match(res.stderr, /Input file not found/i, `${args[0]} stderr: ${res.stderr}`);
      assert.doesNotMatch(res.stderr, /Enter passphrase/i, `${args[0]} prompted before checking file existence`);
    }

    // rotate with existing input but missing new public key fails before passphrase prompt
    const existingSealed = path.join(tmpDir, 'share-nl.pqseal');
    const rotMissingPub = runCli(
      ['rotate', existingSealed, 'ttyOk.priv.json', 'no-such.pub.json', missingOut],
      { cwd: tmpDir, input: '' }
    );
    assert.equal(rotMissingPub.status, 1);
    assert.doesNotMatch(rotMissingPub.stderr, /Enter passphrase/i);

    // sign with existing .pqsig output (without --force) fails before passphrase prompt
    const existingPlain = path.join(tmpDir, 'share-nl-in.txt');
    const existingSig = `${existingPlain}.pqsig`;
    fs.writeFileSync(existingSig, '{}');
    const signExistsRes = runCli(['sign', existingPlain, 'preSign.sign.priv.json'], { cwd: tmpDir, input: '' });
    assert.equal(signExistsRes.status, 1);
    assert.match(signExistsRes.stderr, /Refusing to overwrite/i);
    assert.doesNotMatch(signExistsRes.stderr, /Enter passphrase/i);
    fs.unlinkSync(existingSig);

    console.log('[PASS] CLI 10: Missing input files & output conflicts fail before passphrase prompts or scrypt');
  }

  console.log('\nAll pq-seal CLI security hardening tests passed successfully.');
} finally {
  fs.rmSync(tmpDir, { recursive: true, force: true });
}