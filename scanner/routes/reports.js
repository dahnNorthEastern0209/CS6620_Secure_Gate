// POST /reports: stores a sanitized scan report in S3 using the EC2 instance role.
import { S3Client, PutObjectCommand } from '@aws-sdk/client-s3';

const NAME = /^[A-Za-z0-9._-]{1,100}$/;
const SHA = /^[0-9a-fA-F]{7,40}$/;
const NUM = /^[0-9]{1,20}$/;
const validName = (v) => NAME.test(v) && v !== '.' && v !== '..';

export function registerReportRoutes(app) {
  const bucket = process.env.REPORTS_BUCKET;
  const s3 = bucket ? new S3Client({ region: process.env.AWS_REGION || 'us-east-1' }) : null;

  app.post('/reports', async (req, res) => {
    if (!s3) {
      return res.status(503).json({ stored: false, error: 'Report storage not configured' });
    }
    const { repository, commit, runId, runAttempt = '1', report } = req.body || {};
    const parts = typeof repository === 'string' ? repository.split('/') : [];
    const run = String(runId ?? '');
    const attempt = String(runAttempt);

    if (parts.length !== 2 || !validName(parts[0]) || !validName(parts[1]) ||
        typeof commit !== 'string' || !SHA.test(commit) || !NUM.test(run) || !NUM.test(attempt) ||
        !report || typeof report !== 'object' || Array.isArray(report)) {
      return res.status(400).json({
        stored: false,
        error: 'Invalid repository, commit, runId, runAttempt, or report',
      });
    }

    const [owner, repo] = parts;
    const sha = commit.toLowerCase();
    const key = `repos/${owner}/${repo}/commits/${sha}/scans/${run}-${attempt}.json`;
    const body = JSON.stringify({
      repository, commit: sha, runId: run, runAttempt: attempt,
      storedAt: new Date().toISOString(), report,
    });

    try {
      await s3.send(new PutObjectCommand({
        Bucket: bucket, Key: key, Body: body,
        ContentType: 'application/json', ServerSideEncryption: 'AES256',
      }));
      return res.status(201).json({ stored: true, key });
    } catch (err) {
      console.error('Report upload failed:', err.name, err.message);
      return res.status(502).json({ stored: false, error: 'Failed to store report' });
    }
  });
}
