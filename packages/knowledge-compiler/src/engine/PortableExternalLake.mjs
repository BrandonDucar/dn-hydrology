import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { createReadStream, existsSync, linkSync, mkdirSync, readFileSync, realpathSync, statSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { canonicalJson } from '../adapters/SourceAdapter.ts';
import {
  compileLakeManifest,
  hydrologyDigest,
  MAX_GIT_LAKE_RECORD_BYTES,
  verifyLakeKnowledgeRecord,
} from './GitHydrologyCompiler.mjs';

const SHA256_RE = /^[a-f0-9]{64}$/;
const SAFE_ID_RE = /^[A-Za-z0-9_.-]{1,120}$/;
const SAFE_EVIDENCE_ID_RE = /^[A-Za-z0-9_.:/-]{1,220}$/;

function sha256Buffer(buffer) {
  return createHash('sha256').update(buffer).digest('hex');
}

async function hashBoundedFile(path, expectedBytes) {
  const hash = createHash('sha256'); let bytes = 0;
  for await (const chunk of createReadStream(path, { highWaterMark: 1024 * 1024 })) {
    bytes += chunk.length;
    if (bytes > expectedBytes) throw Error('PORTABLE_FILE_SIZE_MISMATCH');
    hash.update(chunk);
  }
  if (bytes !== expectedBytes) throw Error('PORTABLE_FILE_SIZE_MISMATCH');
  return hash.digest('hex');
}

function assertRelativeNoTraversal(relPath) {
  if (
    typeof relPath !== 'string' ||
    relPath.length === 0 ||
    relPath.includes('..') ||
    relPath.startsWith('/') ||
    relPath.startsWith('\\') ||
    relPath.includes(':')
  ) {
    throw new Error('PORTABLE_LAKE_RELATIVE_PATH_REQUIRED');
  }
}

/**
 * Manages a portable external GitHydrology vault (e.g., on D:\DreamNet\git-hydrology)
 * combining all four layers + full codebase Git mirror in a mount-agnostic directory tree:
 *  - codebase-mirror.git/  (Full bare Git mirror of every commit, branch, tag & tree object)
 *  - lake-repo/            (Git-versioned compact <=64KB records, manifests & river receipts)
 *  - objects/sha256/       (Content-addressed EXTERNAL_OBJECT_STORAGE for >64KB evidence & .git/dreamnet proofs)
 *  - pools/hydrology-index.sqlite (Portable SQLite GitPool query index over commits, refs, lakes, blobs & proofs)
 *  - portable-lake-passport.json  (Drive-letter-independent manifest so the drive can move anywhere)
 */
export class PortableExternalLake {
  constructor({ rootDir, volumeLabel = 'My Passport', lakeId = 'dreamnet-portable-lake-v1' } = {}) {
    if (!rootDir || typeof rootDir !== 'string') {
      throw new Error('PORTABLE_LAKE_ROOT_DIR_REQUIRED');
    }
    if (!SAFE_ID_RE.test(lakeId)) {
      throw new Error('PORTABLE_LAKE_ID_INVALID');
    }
    this.rootDir = resolve(rootDir);
    this.volumeLabel = volumeLabel;
    this.lakeId = lakeId;
    this.codebaseMirrorDir = join(this.rootDir, 'codebase-mirror.git');
    this.lakeRepoDir = join(this.rootDir, 'lake-repo');
    this.lakesDir = join(this.lakeRepoDir, 'lakes');
    this.riversDir = join(this.lakeRepoDir, 'rivers');
    this.objectsDir = join(this.rootDir, 'objects', 'sha256');
    this.poolsDir = join(this.rootDir, 'pools');
    this.sqlitePath = join(this.poolsDir, 'hydrology-index.sqlite');
    this.passportPath = join(this.rootDir, 'portable-lake-passport.json');
    this.db = null;
  }

  initialize({ now = Date.now() } = {}) {
    mkdirSync(this.lakesDir, { recursive: true });
    mkdirSync(this.riversDir, { recursive: true });
    mkdirSync(this.objectsDir, { recursive: true });
    mkdirSync(this.poolsDir, { recursive: true });

    if (!existsSync(join(this.lakeRepoDir, '.git'))) {
      execFileSync('git', ['init', '-b', 'main'], { cwd: this.lakeRepoDir, stdio: 'pipe' });
      execFileSync('git', ['config', 'user.name', 'DreamNet Portable Lake'], { cwd: this.lakeRepoDir, stdio: 'pipe' });
      execFileSync('git', ['config', 'user.email', 'hydrology@dreamnet.local'], { cwd: this.lakeRepoDir, stdio: 'pipe' });
    }

    this.db = new DatabaseSync(this.sqlitePath);
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA synchronous = FULL;
      CREATE TABLE IF NOT EXISTS lake_records (
        record_id TEXT PRIMARY KEY,
        tenant_id TEXT NOT NULL,
        producer_id TEXT NOT NULL,
        record_digest TEXT NOT NULL,
        status TEXT NOT NULL,
        byte_length INTEGER NOT NULL,
        relative_path TEXT NOT NULL,
        compiled_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        acknowledged_count INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS external_objects (
        sha256 TEXT PRIMARY KEY,
        evidence_id TEXT NOT NULL,
        byte_length INTEGER NOT NULL,
        relative_blob_path TEXT NOT NULL,
        portable_uri TEXT NOT NULL,
        stored_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS river_sync_log (
        sync_id TEXT PRIMARY KEY,
        source_repo_head TEXT NOT NULL,
        lake_git_commit TEXT NOT NULL,
        manifest_digest TEXT NOT NULL,
        records_synced INTEGER NOT NULL,
        objects_synced INTEGER NOT NULL,
        synced_at INTEGER NOT NULL,
        receipt_digest TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS git_commits (
        commit_sha TEXT PRIMARY KEY,
        parent_shas TEXT NOT NULL,
        tree_sha TEXT NOT NULL,
        author_name TEXT NOT NULL,
        author_email TEXT NOT NULL,
        authored_at INTEGER NOT NULL,
        committer_name TEXT NOT NULL,
        committed_at INTEGER NOT NULL,
        subject TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_git_commits_authored_at ON git_commits(authored_at DESC);
      CREATE TABLE IF NOT EXISTS git_refs (
        ref_name TEXT PRIMARY KEY,
        commit_sha TEXT NOT NULL,
        ref_category TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS retained_evidence_catalog (
        logical_path TEXT PRIMARY KEY,
        category TEXT NOT NULL,
        sha256 TEXT NOT NULL,
        byte_length INTEGER NOT NULL,
        portable_uri TEXT NOT NULL,
        indexed_at INTEGER NOT NULL
      );
    `);

    this.#writePassport(now);
    return this.getStatus();
  }

  /**
   * Mirrors an entire Git repository (`--mirror`) into `codebase-mirror.git` on the portable lake,
   * scrubs any host-specific local drive path from the mirror config after fetch, and indexes every
   * commit and ref into the SQLite GitPool (`git_commits` & `git_refs`).
   */
  mirrorAndIndexRepositoryHistory({ repoDir, now = Date.now() }) {
    this.#ensureOpen();
    const resolvedRepo = resolve(repoDir);
    if (!existsSync(join(this.codebaseMirrorDir, 'HEAD'))) {
      execFileSync('git', ['clone', '--mirror', resolvedRepo, this.codebaseMirrorDir], {
        stdio: 'pipe',
        maxBuffer: 64 * 1024 * 1024,
      });
    } else {
      execFileSync('git', ['--git-dir', this.codebaseMirrorDir, 'remote', 'set-url', 'origin', resolvedRepo], {
        stdio: 'pipe',
      });
      execFileSync('git', ['--git-dir', this.codebaseMirrorDir, 'remote', 'update', '--prune'], {
        stdio: 'pipe',
        maxBuffer: 64 * 1024 * 1024,
      });
    }
    // Replace host-bound local path in mirror config with mount-independent URI so no C:\ path lingers
    execFileSync(
      'git',
      ['--git-dir', this.codebaseMirrorDir, 'remote', 'set-url', 'origin', `portable-mirror://${this.lakeId}/codebase-mirror.git`],
      { stdio: 'pipe' },
    );

    const logOutput = execFileSync(
      'git',
      [
        '--git-dir',
        this.codebaseMirrorDir,
        'log',
        '--all',
        '--format=%H%x1f%P%x1f%T%x1f%an%x1f%ae%x1f%at%x1f%cn%x1f%ct%x1f%s%x1e',
      ],
      { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 },
    );

    const refsOutput = execFileSync(
      'git',
      ['--git-dir', this.codebaseMirrorDir, 'show-ref'],
      { encoding: 'utf8', maxBuffer: 16 * 1024 * 1024 },
    );

    const upsertCommit = this.db.prepare(`
      INSERT INTO git_commits (
        commit_sha, parent_shas, tree_sha, author_name, author_email,
        authored_at, committer_name, committed_at, subject
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(commit_sha) DO UPDATE SET
        parent_shas = excluded.parent_shas,
        subject = excluded.subject
    `);

    const upsertRef = this.db.prepare(`
      INSERT INTO git_refs (ref_name, commit_sha, ref_category)
      VALUES (?, ?, ?)
      ON CONFLICT(ref_name) DO UPDATE SET
        commit_sha = excluded.commit_sha,
        ref_category = excluded.ref_category
    `);

    let commitsIndexed = 0;
    let refsIndexed = 0;
    let earliestCommitEpoch = null;
    let latestCommitEpoch = null;

    this.db.exec('BEGIN IMMEDIATE');
    try {
      const records = logOutput.split('\x1e');
      for (const raw of records) {
        const trimmed = raw.trim();
        if (!trimmed) continue;
        const parts = trimmed.split('\x1f');
        if (parts.length < 9) continue;
        const [commitSha, parentShas, treeSha, authorName, authorEmail, authoredAtStr, committerName, committedAtStr, subject] = parts;
        const authoredAt = Number.parseInt(authoredAtStr, 10) || 0;
        const committedAt = Number.parseInt(committedAtStr, 10) || 0;
        upsertCommit.run(
          commitSha,
          parentShas,
          treeSha,
          authorName,
          authorEmail,
          authoredAt,
          committerName,
          committedAt,
          subject,
        );
        commitsIndexed += 1;
        if (earliestCommitEpoch === null || authoredAt < earliestCommitEpoch) earliestCommitEpoch = authoredAt;
        if (latestCommitEpoch === null || authoredAt > latestCommitEpoch) latestCommitEpoch = authoredAt;
      }

      this.db.exec('DELETE FROM git_refs');
      for (const line of refsOutput.split(/\r?\n/)) {
        const trimmed = line.trim();
        if (!trimmed) continue;
        const [commitSha, refName] = trimmed.split(/\s+/);
        if (!commitSha || !refName) continue;
        const refCategory = refName.startsWith('refs/heads/')
          ? 'heads'
          : refName.startsWith('refs/tags/')
            ? 'tags'
            : refName.startsWith('refs/remotes/')
              ? 'remotes'
              : 'other';
        upsertRef.run(refName, commitSha, refCategory);
        refsIndexed += 1;
      }
      this.db.exec('COMMIT');
    } catch (error) {
      this.db.exec('ROLLBACK');
      throw error;
    }

    const headSha = execFileSync(
      'git',
      ['--git-dir', this.codebaseMirrorDir, 'rev-parse', 'HEAD'],
      { encoding: 'utf8' },
    ).trim();

    const summary = {
      mirrorRelativePath: 'codebase-mirror.git',
      headSha,
      commitsIndexed,
      refsIndexed,
      earliestCommitEpoch,
      latestCommitEpoch,
      mirroredAt: now,
    };
    this.#writePassport(now, { codebaseMirror: summary });
    return summary;
  }

  /**
   * Stores a retained evidence artifact (e.g. from .git/dreamnet/** or shared continuity)
   * in content-addressed EXTERNAL_OBJECT_STORAGE and catalogs its logical path in SQLite.
   */
  catalogRetainedEvidence({ logicalPath, category, contentBuffer, now = Date.now() }) {
    this.#ensureOpen();
    assertRelativeNoTraversal(logicalPath);
    const evidenceId = `ev:${logicalPath.replace(/[^A-Za-z0-9_.:/-]/g, '_').slice(0, 180)}`;
    const stored = this.putExternalObject({
      evidenceId,
      contentBuffer,
      now,
    });
    this.db.prepare(`
      INSERT INTO retained_evidence_catalog (
        logical_path, category, sha256, byte_length, portable_uri, indexed_at
      ) VALUES (?, ?, ?, ?, ?, ?)
      ON CONFLICT(logical_path) DO UPDATE SET
        category = excluded.category,
        sha256 = excluded.sha256,
        byte_length = excluded.byte_length,
        portable_uri = excluded.portable_uri,
        indexed_at = excluded.indexed_at
    `).run(logicalPath, category, stored.digest, stored.byteLength, stored.objectStorageRef, now);
    return {
      logicalPath,
      category,
      ...stored,
    };
  }

  /**
   * Stores a raw evidence buffer in content-addressed EXTERNAL_OBJECT_STORAGE on the portable drive.
   * Returns a mount-agnostic URI (`external-lake://<lakeId>/sha256/<digest>`) and EvidenceReference.
   */
  putExternalObject({ evidenceId, contentBuffer, now = Date.now() }) {
    this.#ensureOpen();
    if (!SAFE_EVIDENCE_ID_RE.test(evidenceId)) {
      throw new Error('PORTABLE_OBJECT_EVIDENCE_ID_INVALID');
    }
    const buf = Buffer.isBuffer(contentBuffer)
      ? contentBuffer
      : Buffer.from(typeof contentBuffer === 'string' ? contentBuffer : canonicalJson(contentBuffer), 'utf8');
    const digest = sha256Buffer(buf);
    const shardA = digest.slice(0, 2);
    const shardB = digest.slice(2, 4);
    const relativeBlobPath = `objects/sha256/${shardA}/${shardB}/${digest}.blob`;
    assertRelativeNoTraversal(relativeBlobPath);

    const shardDir = join(this.objectsDir, shardA, shardB);
    mkdirSync(shardDir, { recursive: true });
    const fullBlobPath = join(this.rootDir, ...relativeBlobPath.split('/'));
    if (!existsSync(fullBlobPath)) {
      writeFileSync(fullBlobPath, buf);
    } else {
      const existingDigest = sha256Buffer(readFileSync(fullBlobPath));
      if (existingDigest !== digest) {
        throw new Error('PORTABLE_OBJECT_CORRUPTION_DETECTED');
      }
    }

    const portableUri = `external-lake://${this.lakeId}/sha256/${digest}`;
    this.db.prepare(`
      INSERT INTO external_objects (
        sha256, evidence_id, byte_length, relative_blob_path, portable_uri, stored_at
      ) VALUES (?, ?, ?, ?, ?, ?)
      ON CONFLICT(sha256) DO UPDATE SET
        byte_length = excluded.byte_length,
        relative_blob_path = excluded.relative_blob_path
    `).run(digest, evidenceId, buf.byteLength, relativeBlobPath, portableUri, now);

    return {
      evidenceId,
      digest,
      byteLength: buf.byteLength,
      storageLayer: 'EXTERNAL_OBJECT_STORAGE',
      objectStorageRef: portableUri,
      relativeBlobPath,
    };
  }

  /** Pins an existing same-volume file without buffering or duplicating model weights. */
  async pinExternalFile({ evidenceId, filePath, expectedDigest, expectedByteLength, now = Date.now() }) {
    this.#ensureOpen();
    if (!SAFE_EVIDENCE_ID_RE.test(evidenceId) || !SHA256_RE.test(expectedDigest) ||
      !Number.isSafeInteger(expectedByteLength) || expectedByteLength < 0 || expectedByteLength > 64 * 1024 ** 3)
      throw Error('PORTABLE_FILE_BINDING_INVALID');
    const source = realpathSync(filePath), before = statSync(source);
    if (!before.isFile() || before.size !== expectedByteLength) throw Error('PORTABLE_FILE_SIZE_MISMATCH');
    if (await hashBoundedFile(source, expectedByteLength) !== expectedDigest) throw Error('PORTABLE_FILE_DIGEST_MISMATCH');
    const after = statSync(source);
    if (before.dev !== after.dev || before.ino !== after.ino || before.size !== after.size || before.mtimeMs !== after.mtimeMs)
      throw Error('PORTABLE_FILE_CHANGED_DURING_PIN');
    const relativeBlobPath = `objects/sha256/${expectedDigest.slice(0, 2)}/${expectedDigest.slice(2, 4)}/${expectedDigest}.blob`;
    const full = join(this.rootDir, ...relativeBlobPath.split('/'));
    mkdirSync(join(this.objectsDir, expectedDigest.slice(0, 2), expectedDigest.slice(2, 4)), { recursive: true });
    if (!existsSync(full)) {
      try { linkSync(source, full); }
      catch (error) { if (error.code !== 'EEXIST') throw error; }
    }
    const retained = statSync(full);
    if (retained.size !== expectedByteLength) throw Error('PORTABLE_OBJECT_CORRUPTION_DETECTED');
    // A fresh hardlink is the just-verified inode, not a second payload to hash.
    // Existing independent objects still require their own content readback.
    if (Number.isSafeInteger(retained.ino) && retained.ino > 0 && retained.dev === after.dev && retained.ino === after.ino) {
      if (retained.mtimeMs !== after.mtimeMs) throw Error('PORTABLE_FILE_CHANGED_DURING_PIN');
    } else if (await hashBoundedFile(full, expectedByteLength) !== expectedDigest) {
      throw Error('PORTABLE_OBJECT_CORRUPTION_DETECTED');
    }
    const objectStorageRef = `external-lake://${this.lakeId}/sha256/${expectedDigest}`;
    this.db.prepare(`INSERT INTO external_objects VALUES (?,?,?,?,?,?)
      ON CONFLICT(sha256) DO UPDATE SET byte_length=excluded.byte_length,relative_blob_path=excluded.relative_blob_path`)
      .run(expectedDigest, evidenceId, expectedByteLength, relativeBlobPath, objectStorageRef, now);
    return { evidenceId, digest: expectedDigest, byteLength: expectedByteLength,
      storageLayer: 'EXTERNAL_OBJECT_STORAGE', objectStorageRef, relativeBlobPath,
      retentionMode: 'SAME_VOLUME_HARDLINK_HASH_VERIFIED_NOT_WRITE_ISOLATED' };
  }

  async verifyExternalFile(digest) {
    this.#ensureOpen();
    if (!SHA256_RE.test(digest)) throw Error('PORTABLE_OBJECT_DIGEST_INVALID');
    const row = this.db.prepare('SELECT byte_length,relative_blob_path,portable_uri FROM external_objects WHERE sha256=?').get(digest);
    if (!row) throw Error('PORTABLE_OBJECT_NOT_FOUND');
    const expectedPath = `objects/sha256/${digest.slice(0, 2)}/${digest.slice(2, 4)}/${digest}.blob`;
    if (row.relative_blob_path !== expectedPath) throw Error('PORTABLE_OBJECT_PATH_MISMATCH');
    if (await hashBoundedFile(join(this.rootDir, ...expectedPath.split('/')), row.byte_length) !== digest)
      throw Error('PORTABLE_OBJECT_DIGEST_MISMATCH');
    return { digest, byteLength: row.byte_length, objectStorageRef: row.portable_uri, relativeBlobPath: expectedPath };
  }

  /**
   * Verifies and reads an object from content-addressed EXTERNAL_OBJECT_STORAGE by SHA-256 digest.
   */
  getExternalObject(digest) {
    this.#ensureOpen();
    if (!SHA256_RE.test(digest)) {
      throw new Error('PORTABLE_OBJECT_DIGEST_INVALID');
    }
    const shardA = digest.slice(0, 2);
    const shardB = digest.slice(2, 4);
    const relativeBlobPath = `objects/sha256/${shardA}/${shardB}/${digest}.blob`;
    const fullBlobPath = join(this.rootDir, ...relativeBlobPath.split('/'));
    if (!existsSync(fullBlobPath)) {
      throw new Error('PORTABLE_OBJECT_NOT_FOUND');
    }
    const bytes = readFileSync(fullBlobPath);
    if (sha256Buffer(bytes) !== digest) {
      throw new Error('PORTABLE_OBJECT_DIGEST_MISMATCH');
    }
    return {
      digest,
      byteLength: bytes.byteLength,
      relativeBlobPath,
      bytes,
    };
  }

  /**
   * Synchronizes verified GitLake records into the portable lake's Git repository and SQLite GitPool index,
   * validates the batch before writing records, and emits a GitRiver sync receipt.
   */
  syncRiverToPortableLake({
    syncId,
    tenantId,
    manifestId,
    sourceRepoHead,
    records,
    now = Date.now(),
    resolveParent,
  }) {
    this.#ensureOpen();
    if (!SAFE_ID_RE.test(syncId)) {
      throw new Error('PORTABLE_SYNC_ID_INVALID');
    }
    if (!Array.isArray(records) || records.length === 0) {
      throw new Error('PORTABLE_SYNC_RECORDS_REQUIRED');
    }

    // Reject invalid lineage, objects, or manifests before mutating the lake or index.
    const manifestEntriesInput = records.map(item => {
      const verified = verifyLakeKnowledgeRecord(item, { now, resolveParent });
      if (verified.byteLength > MAX_GIT_LAKE_RECORD_BYTES) {
        throw new Error('LAKE_RECORD_EXCEEDS_COMPACT_GIT_BUDGET');
      }
      for (const ev of verified.sourceVersion.evidenceRefs) {
        if (
          ev.storageLayer === 'EXTERNAL_OBJECT_STORAGE' &&
          typeof ev.objectStorageRef === 'string' &&
          ev.objectStorageRef.startsWith(`external-lake://${this.lakeId}/sha256/`)
        ) {
          const obj = this.getExternalObject(ev.digest);
          if (obj.byteLength !== ev.byteLength) {
            throw new Error('PORTABLE_OBJECT_BYTE_LENGTH_MISMATCH');
          }
        }
      }
      const safeFileName = `${verified.recordId.replace(/[^A-Za-z0-9_.-]/g, '_')}.json`;
      const relativePath = `lakes/${safeFileName}`;
      assertRelativeNoTraversal(relativePath);
      return { record: verified, relativePath };
    });
    const manifest = compileLakeManifest({
      tenantId,
      manifestId,
      records: manifestEntriesInput,
      now,
      resolveParent,
    });
    const upsertRecordStmt = this.db.prepare(`
      INSERT INTO lake_records (
        record_id, tenant_id, producer_id, record_digest, status,
        byte_length, relative_path, compiled_at, expires_at, acknowledged_count
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(record_id) DO UPDATE SET
        record_digest = excluded.record_digest,
        status = excluded.status,
        byte_length = excluded.byte_length,
        relative_path = excluded.relative_path,
        compiled_at = excluded.compiled_at,
        expires_at = excluded.expires_at,
        acknowledged_count = excluded.acknowledged_count
    `);

    for (const { record: verified, relativePath } of manifestEntriesInput) {
      writeFileSync(join(this.lakeRepoDir, ...relativePath.split('/')), `${canonicalJson(verified)}\n`, 'utf8');

      upsertRecordStmt.run(
        verified.recordId,
        verified.tenantId,
        verified.producerId,
        verified.recordDigest,
        verified.status,
        verified.byteLength,
        relativePath,
        verified.compiledAt,
        verified.expiresAt,
        verified.consumerAcknowledgments.length,
      );

    }
    writeFileSync(join(this.lakesDir, 'manifest.json'), `${canonicalJson(manifest)}\n`, 'utf8');

    const objectCountRow = this.db.prepare('SELECT COUNT(*) AS count FROM external_objects').get();
    const objectsSynced = Number(objectCountRow?.count ?? 0);

    const riverReceiptBody = {
      schema: 'dreamnet.git-river-portable-sync.v1',
      layer: 'GIT_RIVERS',
      syncId,
      lakeId: this.lakeId,
      tenantId,
      sourceRepoHead,
      manifestId: manifest.manifestId,
      manifestDigest: manifest.manifestDigest,
      recordsSynced: records.length,
      objectsPinnedInVault: objectsSynced,
      portableMountIndependent: true,
      hardcodedDrivePathsUsed: false,
      syncedAt: now,
    };
    const receiptDigest = hydrologyDigest(riverReceiptBody);
    const riverReceipt = {
      ...riverReceiptBody,
      receiptDigest,
    };
    const riverRelativePath = `rivers/${syncId}.json`;
    assertRelativeNoTraversal(riverRelativePath);
    writeFileSync(join(this.lakeRepoDir, ...riverRelativePath.split('/')), `${canonicalJson(riverReceipt)}\n`, 'utf8');

    execFileSync('git', ['add', 'lakes', 'rivers'], { cwd: this.lakeRepoDir, stdio: 'pipe' });
    const statusOut = execFileSync('git', ['status', '--porcelain'], { cwd: this.lakeRepoDir, encoding: 'utf8' }).trim();
    if (statusOut.length > 0) {
      execFileSync('git', ['commit', '-m', `river-sync(${syncId}): ${records.length} lake record(s)`], {
        cwd: this.lakeRepoDir,
        stdio: 'pipe',
      });
    }
    const lakeGitCommit = execFileSync('git', ['rev-parse', 'HEAD'], {
      cwd: this.lakeRepoDir,
      encoding: 'utf8',
    }).trim();

    this.db.prepare(`
      INSERT INTO river_sync_log (
        sync_id, source_repo_head, lake_git_commit, manifest_digest,
        records_synced, objects_synced, synced_at, receipt_digest
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(sync_id) DO UPDATE SET
        lake_git_commit = excluded.lake_git_commit,
        manifest_digest = excluded.manifest_digest,
        receipt_digest = excluded.receipt_digest
    `).run(
      syncId,
      sourceRepoHead,
      lakeGitCommit,
      manifest.manifestDigest,
      records.length,
      objectsSynced,
      now,
      receiptDigest,
    );

    this.#writePassport(now, {
      latestLakeGitCommit: lakeGitCommit,
      latestManifestDigest: manifest.manifestDigest,
      latestRiverReceiptDigest: receiptDigest,
    });

    return {
      ...riverReceipt,
      lakeGitCommit,
      manifest,
    };
  }

  queryPool({ status, tenantId } = {}) {
    this.#ensureOpen();
    let sql = 'SELECT * FROM lake_records WHERE 1=1';
    const params = [];
    if (status) {
      sql += ' AND status = ?';
      params.push(status);
    }
    if (tenantId) {
      sql += ' AND tenant_id = ?';
      params.push(tenantId);
    }
    sql += ' ORDER BY compiled_at DESC';
    return this.db.prepare(sql).all(...params);
  }

  queryGitCommits({ searchSubject, authorName, limit = 25 } = {}) {
    this.#ensureOpen();
    let sql = 'SELECT * FROM git_commits WHERE 1=1';
    const params = [];
    if (searchSubject) {
      sql += ' AND subject LIKE ?';
      params.push(`%${searchSubject}%`);
    }
    if (authorName) {
      sql += ' AND author_name = ?';
      params.push(authorName);
    }
    sql += ' ORDER BY authored_at DESC LIMIT ?';
    params.push(Math.min(Math.max(1, Number(limit) || 25), 500));
    return this.db.prepare(sql).all(...params);
  }

  getStatus() {
    this.#ensureOpen();
    const recordCount = Number(this.db.prepare('SELECT COUNT(*) AS c FROM lake_records').get()?.c ?? 0);
    const objectStats = this.db.prepare(
      'SELECT COUNT(*) AS c, COALESCE(SUM(byte_length), 0) AS total_bytes FROM external_objects',
    ).get();
    const syncCount = Number(this.db.prepare('SELECT COUNT(*) AS c FROM river_sync_log').get()?.c ?? 0);
    const commitCount = Number(this.db.prepare('SELECT COUNT(*) AS c FROM git_commits').get()?.c ?? 0);
    const refCount = Number(this.db.prepare('SELECT COUNT(*) AS c FROM git_refs').get()?.c ?? 0);
    const catalogCount = Number(this.db.prepare('SELECT COUNT(*) AS c FROM retained_evidence_catalog').get()?.c ?? 0);
    return {
      schema: 'dreamnet.portable-external-lake-status.v1',
      lakeId: this.lakeId,
      volumeLabel: this.volumeLabel,
      layout: {
        codebaseMirrorRelative: 'codebase-mirror.git',
        lakeRepoRelative: 'lake-repo',
        lakesRelative: 'lake-repo/lakes',
        riversRelative: 'lake-repo/rivers',
        objectsRelative: 'objects/sha256',
        poolSqliteRelative: 'pools/hydrology-index.sqlite',
      },
      counts: {
        gitCommitsIndexed: commitCount,
        gitRefsIndexed: refCount,
        retainedEvidenceFiles: catalogCount,
        lakeRecords: recordCount,
        externalObjects: Number(objectStats?.c ?? 0),
        externalObjectBytes: Number(objectStats?.total_bytes ?? 0),
        riverSyncCommits: syncCount,
      },
    };
  }

  close() {
    if (this.db) {
      this.db.close();
      this.db = null;
    }
  }

  #ensureOpen() {
    if (!this.db) {
      this.initialize();
    }
  }

  #writePassport(now, latest = {}) {
    const status = this.getStatus();
    let existingLatest = {};
    if (existsSync(this.passportPath)) {
      try {
        existingLatest = JSON.parse(readFileSync(this.passportPath, 'utf8'))?.latest ?? {};
      } catch {
        existingLatest = {};
      }
    }
    const mergedLatest = { ...existingLatest, ...latest };
    const passportBody = {
      schema: 'dreamnet.portable-lake-passport.v1',
      lakeId: this.lakeId,
      volumeLabel: this.volumeLabel,
      updatedAt: now,
      portableMountContract: {
        driveLetterIndependent: true,
        uriScheme: `external-lake://${this.lakeId}/sha256/<digest>`,
        codebaseMirrorRelativePath: 'codebase-mirror.git',
        gitLakeRepoRelativePath: 'lake-repo',
        gitPoolSqliteRelativePath: 'pools/hydrology-index.sqlite',
        externalObjectsRelativePath: 'objects/sha256',
      },
      counts: status.counts,
      latest: mergedLatest,
    };
    const passport = {
      ...passportBody,
      passportDigest: hydrologyDigest(passportBody),
    };
    writeFileSync(this.passportPath, `${canonicalJson(passport)}\n`, 'utf8');
  }
}
