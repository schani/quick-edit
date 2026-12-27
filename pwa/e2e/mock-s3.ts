import crypto from 'node:crypto';
import http from 'node:http';

export interface MockS3Server {
  url: string;
  bucket: string;
  makeSyncCode(prefix?: string, key?: Buffer): string;
  setFault(fault: { status?: number; noSuchBucket?: boolean } | null): void;
  setDelayMs(delayMs: number): void;
  wipe(): void;
  objectKeys(): string[];
  close(): Promise<void>;
}

function base64Url(buf: Buffer): string {
  return buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

/**
 * In-process S3-compatible HTTP server with real CORS headers (`ExposeHeaders: ETag`),
 * `If-Match`, `If-None-Match` (`304` and `*` -> `412`), and fault injection for E2E tests.
 */
export async function startMockS3Server(bucketName = 'qe-e2e'): Promise<MockS3Server> {
  const objects = new Map<string, { body: Buffer; etag: string }>();
  let nextEtag = 0;
  let fault: { status?: number; noSuchBucket?: boolean } | null = null;
  let delayMs = 0;

  const setCors = (req: http.IncomingMessage, res: http.ServerResponse) => {
    const origin = req.headers.origin ?? '*';
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Access-Control-Allow-Methods', 'GET, PUT, DELETE, HEAD, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'if-match, if-none-match, content-type');
    res.setHeader('Access-Control-Expose-Headers', 'ETag');
    res.setHeader('Access-Control-Max-Age', '86400');
  };

  const server = http.createServer((req, res) => {
    setCors(req, res);
    if (req.method === 'OPTIONS') {
      res.writeHead(204);
      res.end();
      return;
    }

    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => {
      const handle = () => {
      const body = Buffer.concat(chunks);
      const url = new URL(req.url ?? '/', 'http://127.0.0.1');
      const path = url.pathname.replace(/^\/+/, '');
      const slash = path.indexOf('/');
      const key = slash >= 0 ? path.slice(slash + 1) : path;

      if (fault?.status) {
        res.writeHead(fault.status);
        res.end();
        return;
      }
      if (fault?.noSuchBucket) {
        res.writeHead(404, { 'Content-Type': 'application/xml' });
        res.end('<Error><Code>NoSuchBucket</Code></Error>');
        return;
      }

      if (req.method === 'GET') {
        const entry = objects.get(key);
        if (!entry) {
          res.writeHead(404, { 'Content-Type': 'application/xml' });
          res.end('<Error><Code>NoSuchKey</Code></Error>');
          return;
        }
        if (req.headers['if-none-match'] === entry.etag) {
          // Mirror Cloudflare R2's real behavior: omit CORS headers on 304 so E2E catches
          // any regression if browser FetchTransport ever sends conditional GETs again!
          res.removeHeader('Access-Control-Allow-Origin');
          res.removeHeader('Access-Control-Expose-Headers');
          res.writeHead(304, { ETag: entry.etag });
          res.end();
          return;
        }
        res.writeHead(200, { ETag: entry.etag, 'Content-Type': 'application/octet-stream' });
        res.end(entry.body);
        return;
      }

      if (req.method === 'PUT') {
        const existing = objects.get(key);
        const ifMatch = req.headers['if-match'];
        const ifNoneMatch = req.headers['if-none-match'];
        if (ifMatch && (!existing || existing.etag !== ifMatch)) {
          res.writeHead(412);
          res.end();
          return;
        }
        if (ifNoneMatch === '*' && existing) {
          res.writeHead(412);
          res.end();
          return;
        }
        nextEtag += 1;
        const etag = `"${nextEtag}"`;
        objects.set(key, { body, etag });
        res.writeHead(200, { ETag: etag });
        res.end();
        return;
      }

      if (req.method === 'DELETE') {
        objects.delete(key);
        res.writeHead(204);
        res.end();
        return;
      }

      res.writeHead(405);
      res.end();
      };
      if (delayMs > 0) {
        setTimeout(handle, delayMs);
      } else {
        handle();
      }
    });
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const addr = server.address();
  if (!addr || typeof addr === 'string') {
    throw new Error('Failed to bind mock S3 server');
  }
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  return {
    url: baseUrl,
    bucket: bucketName,
    makeSyncCode(prefix = 'e2e/', key = crypto.randomBytes(32)): string {
      const payload = {
        endpoint: baseUrl,
        bucket: bucketName,
        prefix,
        key_id: 'e2e-key-id',
        secret: 'e2e-secret-access-key',
        key: base64Url(key),
      };
      return 'qesync1.' + base64Url(Buffer.from(JSON.stringify(payload)));
    },
    setFault(next) {
      fault = next;
    },
    setDelayMs(ms) {
      delayMs = ms;
    },
    wipe() {
      objects.clear();
    },
    objectKeys() {
      return [...objects.keys()].sort();
    },
    async close() {
      await new Promise<void>((resolve, reject) =>
        server.close((err) => (err ? reject(err) : resolve())),
      );
    },
  };
}
