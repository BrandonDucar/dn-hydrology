import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { PortableExternalLake } from '../src/engine/PortableExternalLake.mjs';

const sha = b => createHash('sha256').update(b).digest('hex');
function fixture(t) {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'portable-model-')));
  const lake = new PortableExternalLake({ rootDir: path.join(root, 'lake') }); lake.initialize();
  t.after(() => { lake.close(); assert.equal(path.dirname(root), fs.realpathSync(os.tmpdir())); fs.rmSync(root, { recursive: true, force: true }); });
  const file = path.join(root, 'model.bin'), bytes = Buffer.alloc(1024 * 1024, 37); fs.writeFileSync(file, bytes);
  return { root, lake, file, bytes, args: { evidenceId: 'ev:local-model', filePath: file, expectedDigest: sha(bytes), expectedByteLength: bytes.length } };
}

test('model file is streamed into existing CAS/index and same bytes deduplicate without a second copy', async t => {
  const { lake, file, args } = fixture(t);
  const first = await lake.pinExternalFile(args), second = await lake.pinExternalFile(args);
  assert.equal(first.digest, second.digest);
  const stored = path.join(lake.rootDir, first.relativeBlobPath);
  assert.equal(fs.statSync(file).ino, fs.statSync(stored).ino);
  assert.equal(lake.db.prepare('SELECT count(*) AS n FROM external_objects').get().n, 1);
  assert.equal((await lake.verifyExternalFile(first.digest)).byteLength, args.expectedByteLength);
  assert.equal(first.retentionMode, 'SAME_VOLUME_HARDLINK_HASH_VERIFIED_NOT_WRITE_ISOLATED');
});

test('wrong size, digest or unbounded input cannot create a pinned object', async t => {
  const { lake, args } = fixture(t);
  await assert.rejects(lake.pinExternalFile({ ...args, expectedByteLength: args.expectedByteLength + 1 }), /SIZE_MISMATCH/);
  await assert.rejects(lake.pinExternalFile({ ...args, expectedDigest: '0'.repeat(64) }), /DIGEST_MISMATCH/);
  await assert.rejects(lake.pinExternalFile({ ...args, expectedByteLength: Infinity }), /BINDING_INVALID/);
  assert.equal(lake.db.prepare('SELECT count(*) AS n FROM external_objects').get().n, 0);
});

test('hardlinks are not write isolation: changed bytes fail later verification', async t => {
  const { lake, args, file, bytes } = fixture(t);
  const pinned = await lake.pinExternalFile(args);
  fs.writeFileSync(file, Buffer.alloc(bytes.length, 23));
  await assert.rejects(lake.verifyExternalFile(pinned.digest), /DIGEST_MISMATCH/);
});

test('an independently replaced CAS file is rehashed and cannot masquerade as the verified source inode', async t => {
  const { lake, args, bytes } = fixture(t);
  const pinned = await lake.pinExternalFile(args), stored = path.join(lake.rootDir, pinned.relativeBlobPath);
  fs.unlinkSync(stored); fs.writeFileSync(stored, Buffer.alloc(bytes.length, 19));
  await assert.rejects(lake.pinExternalFile(args), /CORRUPTION_DETECTED/);
});
