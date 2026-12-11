import fs from 'fs';
import path from 'path';
import { pipeline } from 'stream/promises';
import { Readable } from 'stream';
import {
  AbortMultipartUploadCommand,
  CompleteMultipartUploadCommand,
  CreateMultipartUploadCommand,
  DeleteObjectCommand,
  HeadBucketCommand,
  HeadObjectCommand,
  GetObjectCommand,
  S3Client,
  UploadPartCommand,
} from '@aws-sdk/client-s3';
import { getSignedUrl } from '@aws-sdk/s3-request-presigner';

const GIB = 1024 * 1024 * 1024;
const MIB = 1024 * 1024;

export interface StorageCapabilities {
  providerName: 's3_multipart' | 'local_chunked';
  displayLabel: string;
  supportsDirectPresignedParts: boolean;
  supportsResumableMultipart: boolean;
  maxSingleObjectBytes: number;
  recommendedPartSizeBytes: number;
  maxPartsPerUpload: number;
  isConfiguredFor600GbPlus: boolean;
  availableDiskBytes: number | null;
  configurationNote: string;
}

export interface StorageInitResult {
  providerUploadId: string;
  storageProvider: 's3_multipart' | 'local_chunked';
  uploadProtocol: 's3_multipart' | 'chunked_stream';
  storageBucket: string;
  partSizeBytes: number;
}

export interface StorageProvider {
  getCapabilities(): Promise<StorageCapabilities>;
  checkHealth(): Promise<{ healthy: boolean; message: string; availableBytes: number | null }>;
  initiateUpload(params: {
    bucket: string;
    key: string;
    mimeType: string;
    expectedSizeBytes: number;
  }): Promise<StorageInitResult>;
  getPartUploadTarget(params: {
    bucket: string;
    key: string;
    providerUploadId: string;
    partNumber: number;
  }): Promise<{ mode: 'presigned_put' | 'server_chunk_endpoint'; url: string }>;
  writeLocalPart?(params: {
    key: string;
    providerUploadId: string;
    partNumber: number;
    stream: Readable;
  }): Promise<{ bytesWritten: number; etag: string }>;
  completeUpload(params: {
    bucket: string;
    key: string;
    providerUploadId: string;
    parts: Array<{ partNumber: number; etag: string }>;
  }): Promise<{ verifiedSizeBytes: number; objectVersionId: string | null }>;
  abortUpload(params: { bucket: string; key: string; providerUploadId: string }): Promise<void>;
  headObject(params: { bucket: string; key: string }): Promise<{ exists: boolean; sizeBytes: number }>;
  getDownloadAccess(params: {
    bucket: string;
    key: string;
    fileName: string;
    inline: boolean;
  }): Promise<{ mode: 'signed_url' | 'local_stream'; url?: string; localPath?: string }>;
  deleteObject(params: { bucket: string; key: string }): Promise<void>;
}

// ============================================================================
// 1. S3-COMPATIBLE MULTIPART STORAGE ADAPTER (50 GB PDF / 600 GB+ VIDEO READY)
// ============================================================================

class S3MultipartStorageProvider implements StorageProvider {
  private client: S3Client;
  private bucket: string;

  constructor() {
    this.bucket = process.env['S3_BUCKET'] || '';
    this.client = new S3Client({
      region: process.env['S3_REGION'] || 'auto',
      endpoint: process.env['S3_ENDPOINT'] || undefined,
      forcePathStyle: Boolean(process.env['S3_ENDPOINT']),
      credentials: {
        accessKeyId: process.env['S3_ACCESS_KEY_ID'] || '',
        secretAccessKey: process.env['S3_SECRET_ACCESS_KEY'] || '',
      },
    });
  }

  async getCapabilities(): Promise<StorageCapabilities> {
    // S3 supports up to 5 TiB per object (10,000 parts x up to 5 GiB each).
    return {
      providerName: 's3_multipart',
      displayLabel: 'S3-Compatible Multipart Object Storage',
      supportsDirectPresignedParts: true,
      supportsResumableMultipart: true,
      maxSingleObjectBytes: 5 * 1024 * GIB, // 5 TiB
      recommendedPartSizeBytes: 64 * MIB, // 64 MiB chunks -> 600 GB = ~9,600 parts (< 10,000 limit)
      maxPartsPerUpload: 10000,
      isConfiguredFor600GbPlus: true,
      availableDiskBytes: null,
      configurationNote: `Connected to bucket "${this.bucket}". Direct browser-to-object-storage presigned multipart PUT enabled up to 5 TiB/object.`,
    };
  }

  async checkHealth() {
    try {
      await this.client.send(new HeadBucketCommand({ Bucket: this.bucket }));
      return { healthy: true, message: `Bucket "${this.bucket}" reachable`, availableBytes: null };
    } catch (err: unknown) {
      return {
        healthy: false,
        message: err instanceof Error ? err.message : 'S3 bucket check failed',
        availableBytes: null,
      };
    }
  }

  async initiateUpload(params: {
    bucket: string;
    key: string;
    mimeType: string;
    expectedSizeBytes: number;
  }): Promise<StorageInitResult> {
    // Dynamically choose part size so totalParts <= 9500 (S3 max 10,000 parts)
    const minPartForSize = Math.ceil(params.expectedSizeBytes / 9500);
    const partSizeBytes = Math.max(8 * MIB, Math.min(512 * MIB, Math.max(64 * MIB, minPartForSize)));
    const targetBucket = this.bucket;

    const cmd = new CreateMultipartUploadCommand({
      Bucket: targetBucket,
      Key: `${params.bucket}/${params.key}`,
      ContentType: params.mimeType,
    });
    const res = await this.client.send(cmd);
    if (!res.UploadId) {
      throw new Error('Object storage did not return a multipart UploadId.');
    }
    return {
      providerUploadId: res.UploadId,
      storageProvider: 's3_multipart',
      uploadProtocol: 's3_multipart',
      storageBucket: targetBucket,
      partSizeBytes,
    };
  }

  async getPartUploadTarget(params: {
    bucket: string;
    key: string;
    providerUploadId: string;
    partNumber: number;
  }) {
    const cmd = new UploadPartCommand({
      Bucket: this.bucket,
      Key: `${params.bucket}/${params.key}`,
      UploadId: params.providerUploadId,
      PartNumber: params.partNumber,
    });
    const url = await getSignedUrl(this.client, cmd, { expiresIn: 900 });
    return { mode: 'presigned_put' as const, url };
  }

  async completeUpload(params: {
    bucket: string;
    key: string;
    providerUploadId: string;
    parts: Array<{ partNumber: number; etag: string }>;
  }) {
    const sorted = [...params.parts]
      .sort((a, b) => a.partNumber - b.partNumber)
      .map((p) => ({ PartNumber: p.partNumber, ETag: p.etag }));

    const completeRes = await this.client.send(
      new CompleteMultipartUploadCommand({
        Bucket: this.bucket,
        Key: `${params.bucket}/${params.key}`,
        UploadId: params.providerUploadId,
        MultipartUpload: { Parts: sorted },
      }),
    );

    const head = await this.client.send(
      new HeadObjectCommand({
        Bucket: this.bucket,
        Key: `${params.bucket}/${params.key}`,
      }),
    );

    return {
      verifiedSizeBytes: Number(head.ContentLength ?? 0),
      objectVersionId: completeRes.VersionId ?? head.VersionId ?? null,
    };
  }

  async abortUpload(params: { bucket: string; key: string; providerUploadId: string }) {
    await this.client.send(
      new AbortMultipartUploadCommand({
        Bucket: this.bucket,
        Key: `${params.bucket}/${params.key}`,
        UploadId: params.providerUploadId,
      }),
    );
  }

  async headObject(params: { bucket: string; key: string }) {
    try {
      const head = await this.client.send(
        new HeadObjectCommand({
          Bucket: this.bucket,
          Key: `${params.bucket}/${params.key}`,
        }),
      );
      return { exists: true, sizeBytes: Number(head.ContentLength ?? 0) };
    } catch {
      return { exists: false, sizeBytes: 0 };
    }
  }

  async getDownloadAccess(params: {
    bucket: string;
    key: string;
    fileName: string;
    inline: boolean;
  }) {
    const disposition = params.inline ? 'inline' : 'attachment';
    const cmd = new GetObjectCommand({
      Bucket: this.bucket,
      Key: `${params.bucket}/${params.key}`,
      ResponseContentDisposition: `${disposition}; filename="${encodeURIComponent(params.fileName)}"`,
    });
    const url = await getSignedUrl(this.client, cmd, { expiresIn: 300 });
    return { mode: 'signed_url' as const, url };
  }

  async deleteObject(params: { bucket: string; key: string }) {
    await this.client.send(
      new DeleteObjectCommand({
        Bucket: this.bucket,
        Key: `${params.bucket}/${params.key}`,
      }),
    );
  }
}

// ============================================================================
// 2. LOCAL STREAMING CHUNKED OBJECT ADAPTER (CONFINED WORKSPACE DISK STORE)
// ============================================================================

const LOCAL_BASE_DIR = path.resolve(process.cwd(), '.cribebase_storage');
const LOCAL_OBJECTS_DIR = path.resolve(LOCAL_BASE_DIR, 'objects');
const LOCAL_TMP_DIR = path.resolve(LOCAL_BASE_DIR, 'tmp_parts');

function ensureLocalDirs() {
  fs.mkdirSync(LOCAL_OBJECTS_DIR, { recursive: true });
  fs.mkdirSync(LOCAL_TMP_DIR, { recursive: true });
}

function resolveConfinedPath(baseDir: string, relativeKey: string): string {
  const cleaned = relativeKey.replace(/^\/+/, '');
  const resolved = path.resolve(baseDir, cleaned);
  if (!resolved.startsWith(baseDir + path.sep)) {
    throw new Error('Invalid storage path traversal attempt blocked.');
  }
  return resolved;
}

class LocalChunkedStorageProvider implements StorageProvider {
  async getCapabilities(): Promise<StorageCapabilities> {
    ensureLocalDirs();
    let availableDiskBytes: number | null = null;
    try {
      const stats = await fs.promises.statfs(LOCAL_BASE_DIR);
      availableDiskBytes = Number(stats.bavail) * Number(stats.bsize);
    } catch {
      availableDiskBytes = null;
    }

    // Never claim 600 GB single-object support if local ephemeral container disk is smaller!
    const safeMaxObject = availableDiskBytes !== null ? Math.max(0, Math.floor(availableDiskBytes * 0.85)) : 2 * GIB;

    return {
      providerName: 'local_chunked',
      displayLabel: 'Local Streaming Chunked Store (Preview Volume)',
      supportsDirectPresignedParts: false,
      supportsResumableMultipart: true,
      maxSingleObjectBytes: safeMaxObject,
      recommendedPartSizeBytes: 4 * MIB,
      maxPartsPerUpload: 200000,
      isConfiguredFor600GbPlus: safeMaxObject >= 600 * GIB,
      availableDiskBytes,
      configurationNote:
        safeMaxObject >= 600 * GIB
          ? 'Local streaming chunked volume has >= 600 GiB free capacity.'
          : 'Running on local container volume. Configure S3_BUCKET, S3_ACCESS_KEY_ID, and S3_SECRET_ACCESS_KEY in Secrets to unlock direct-to-object-storage 50 GB PDF & 600 GB+ video uploads.',
    };
  }

  async checkHealth() {
    try {
      ensureLocalDirs();
      const stats = await fs.promises.statfs(LOCAL_BASE_DIR);
      const availableBytes = Number(stats.bavail) * Number(stats.bsize);
      return {
        healthy: true,
        message: 'Local streaming object store writable',
        availableBytes,
      };
    } catch (err: unknown) {
      return {
        healthy: false,
        message: err instanceof Error ? err.message : 'Local storage error',
        availableBytes: null,
      };
    }
  }

  async initiateUpload(params: {
    bucket: string;
    key: string;
    mimeType: string;
    expectedSizeBytes: number;
  }): Promise<StorageInitResult> {
    ensureLocalDirs();
    const uploadId = `local_${Date.now()}_${Math.random().toString(36).slice(2, 10)}`;
    const tmpDir = resolveConfinedPath(LOCAL_TMP_DIR, uploadId);
    await fs.promises.mkdir(tmpDir, { recursive: true });
    // Choose 4 MiB parts for reliable resumable chunking in browser
    const partSizeBytes = Math.max(4 * MIB, Math.ceil(params.expectedSizeBytes / 10000));
    return {
      providerUploadId: uploadId,
      storageProvider: 'local_chunked',
      uploadProtocol: 'chunked_stream',
      storageBucket: params.bucket,
      partSizeBytes,
    };
  }

  async getPartUploadTarget(params: {
    bucket: string;
    key: string;
    providerUploadId: string;
    partNumber: number;
  }) {
    return {
      mode: 'server_chunk_endpoint' as const,
      url: `/api/uploads/part/${encodeURIComponent(params.providerUploadId)}/${params.partNumber}`,
    };
  }

  async writeLocalPart(params: {
    key: string;
    providerUploadId: string;
    partNumber: number;
    stream: Readable;
  }) {
    ensureLocalDirs();
    const partDir = resolveConfinedPath(LOCAL_TMP_DIR, params.providerUploadId);
    await fs.promises.mkdir(partDir, { recursive: true });
    const partPath = resolveConfinedPath(partDir, `part_${String(params.partNumber).padStart(7, '0')}`);

    const ws = fs.createWriteStream(partPath);
    await pipeline(params.stream, ws);
    const stat = await fs.promises.stat(partPath);
    return {
      bytesWritten: stat.size,
      etag: `"local-${params.partNumber}-${stat.size}"`,
    };
  }

  async completeUpload(params: {
    bucket: string;
    key: string;
    providerUploadId: string;
    parts: Array<{ partNumber: number; etag: string }>;
  }) {
    ensureLocalDirs();
    const targetPath = resolveConfinedPath(LOCAL_OBJECTS_DIR, `${params.bucket}/${params.key}`);
    await fs.promises.mkdir(path.dirname(targetPath), { recursive: true });

    const partDir = resolveConfinedPath(LOCAL_TMP_DIR, params.providerUploadId);
    const sorted = [...params.parts].sort((a, b) => a.partNumber - b.partNumber);

    const out = fs.createWriteStream(targetPath);
    try {
      for (const p of sorted) {
        const partPath = resolveConfinedPath(partDir, `part_${String(p.partNumber).padStart(7, '0')}`);
        await new Promise<void>((resolve, reject) => {
          const rs = fs.createReadStream(partPath);
          rs.on('error', reject);
          rs.on('end', resolve);
          rs.pipe(out, { end: false });
        });
      }
      await new Promise<void>((resolve, reject) => {
        out.on('error', reject);
        out.end(resolve);
      });
    } catch (err) {
      out.destroy();
      throw err;
    }

    const finalStat = await fs.promises.stat(targetPath);
    // Clean up temporary parts folder
    await fs.promises.rm(partDir, { recursive: true, force: true });

    return {
      verifiedSizeBytes: finalStat.size,
      objectVersionId: `v1-${finalStat.mtimeMs}`,
    };
  }

  async abortUpload(params: { bucket: string; key: string; providerUploadId: string }) {
    const partDir = resolveConfinedPath(LOCAL_TMP_DIR, params.providerUploadId);
    await fs.promises.rm(partDir, { recursive: true, force: true });
  }

  async headObject(params: { bucket: string; key: string }) {
    try {
      const targetPath = resolveConfinedPath(LOCAL_OBJECTS_DIR, `${params.bucket}/${params.key}`);
      const stat = await fs.promises.stat(targetPath);
      return { exists: true, sizeBytes: stat.size };
    } catch {
      return { exists: false, sizeBytes: 0 };
    }
  }

  async getDownloadAccess(params: { bucket: string; key: string }) {
    const localPath = resolveConfinedPath(LOCAL_OBJECTS_DIR, `${params.bucket}/${params.key}`);
    return { mode: 'local_stream' as const, localPath };
  }

  async deleteObject(params: { bucket: string; key: string }) {
    const localPath = resolveConfinedPath(LOCAL_OBJECTS_DIR, `${params.bucket}/${params.key}`);
    await fs.promises.rm(localPath, { force: true });
  }
}

let s3Instance: S3MultipartStorageProvider | null = null;
const localInstance = new LocalChunkedStorageProvider();

export function isS3Configured(): boolean {
  return Boolean(
    process.env['CRIBEBASE_STORAGE_PROVIDER'] !== 'local' &&
      process.env['S3_BUCKET'] &&
      process.env['S3_ACCESS_KEY_ID'] &&
      process.env['S3_SECRET_ACCESS_KEY'],
  );
}

export function getStorageProvider(forceProviderName?: string): StorageProvider {
  if (forceProviderName === 'local_chunked') return localInstance;
  if (forceProviderName === 's3_multipart' || isS3Configured()) {
    if (!s3Instance) s3Instance = new S3MultipartStorageProvider();
    return s3Instance;
  }
  return localInstance;
}
