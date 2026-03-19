const express = require('express');
const path = require('path');
const fs = require('fs');
const { v4: uuidv4 } = require('uuid');
const { authenticateToken } = require('./auth');
const db = require('./db');

const router = express.Router();

const UPLOAD_DIR = path.join(__dirname, 'uploads');
const ALLOWED_EXTENSIONS = new Set(['.pdf', '.png', '.jpg', '.jpeg', '.txt', '.doc', '.docx']);
const ALLOWED_MIME_TYPES = new Set([
  'application/msword',
  'application/pdf',
  'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  'image/jpeg',
  'image/png',
  'text/plain'
]);
const MAX_FILE_SIZE = Number(process.env.MAX_UPLOAD_BYTES || 10 * 1024 * 1024);

if (!fs.existsSync(UPLOAD_DIR)) {
  fs.mkdirSync(UPLOAD_DIR, { recursive: true });
}

function isNonEmptyString(value) {
  return typeof value === 'string' && value.trim().length > 0;
}

function parseBoolean(value) {
  if (value === true || value === 'true') {
    return true;
  }

  if (value === false || value === 'false') {
    return false;
  }

  return false;
}

function buildSafeDocument(doc) {
  return {
    id: doc._id,
    title: doc.title,
    filename: doc.filename,
    mimetype: doc.mimetype,
    size: doc.size,
    uploadedBy: doc.uploadedBy,
    department: doc.department,
    confidential: doc.confidential,
    createdAt: doc.createdAt,
    updatedAt: doc.updatedAt
  };
}

function canAccessDocument(user, doc) {
  if (!user || !doc) {
    return false;
  }

  if (user.role === 'admin') {
    return true;
  }

  if (String(doc.uploadedBy._id || doc.uploadedBy) === String(user.id)) {
    return true;
  }

  // Confidential documents are limited to admins or the original uploader.
  if (doc.confidential) {
    return false;
  }

  return Boolean(user.department) && doc.department === user.department;
}

function canDeleteDocument(user, doc) {
  if (!user || !doc) {
    return false;
  }

  return user.role === 'admin' || String(doc.uploadedBy._id || doc.uploadedBy) === String(user.id);
}

function resolveDocumentPath(storedPath) {
  const resolvedUploadDir = path.resolve(UPLOAD_DIR);
  const resolvedDocumentPath = path.resolve(storedPath);

  // Downloads and deletes must stay inside the managed upload directory even
  // if document metadata is tampered with.
  if (!resolvedDocumentPath.startsWith(`${resolvedUploadDir}${path.sep}`)) {
    throw new Error('Invalid document path');
  }

  return resolvedDocumentPath;
}

async function getDocumentForRequest(documentId) {
  if (!isNonEmptyString(documentId)) {
    return null;
  }

  return db.findDocumentById(documentId.trim());
}

router.post('/upload', authenticateToken, async (req, res) => {
  try {
    if (!req.files || !req.files.document) {
      return res.status(400).json({ error: 'No file uploaded' });
    }

    const file = req.files.document;
    const ext = path.extname(file.name).toLowerCase();

    if (!ALLOWED_EXTENSIONS.has(ext) || !ALLOWED_MIME_TYPES.has(file.mimetype)) {
      return res.status(400).json({ error: 'File type is not allowed' });
    }

    if (!Number.isFinite(file.size) || file.size <= 0 || file.size > MAX_FILE_SIZE) {
      return res.status(400).json({ error: 'File size is invalid or exceeds the allowed limit' });
    }

    const filename = `${uuidv4()}${ext}`;
    const uploadPath = path.join(UPLOAD_DIR, filename);
    const title = isNonEmptyString(req.body.title) ? req.body.title.trim() : file.name;
    const confidential = parseBoolean(req.body.confidential);
    // Only admins can override the owning department during upload.
    const department = req.user.role === 'admin' && isNonEmptyString(req.body.department)
      ? req.body.department.trim()
      : req.user.department;

    if (!isNonEmptyString(department)) {
      return res.status(400).json({ error: 'A department is required for file uploads' });
    }

    await file.mv(uploadPath);

    const doc = new db.Document({
      title,
      filename,
      path: uploadPath,
      mimetype: file.mimetype,
      size: file.size,
      uploadedBy: req.user.id,
      department,
      confidential
    });
    await doc.save();
    await doc.populate('uploadedBy', 'name email department role');

    await db.logAction('file_upload', req.user.id, `Uploaded ${file.name}`, req.ip);

    res.json({ message: 'File uploaded successfully', document: buildSafeDocument(doc) });
  } catch (err) {
    res.status(500).json({ error: 'Upload failed' });
  }
});

async function handleDownload(req, res) {
  try {
    // Files are retrieved by document id rather than by user-supplied path or
    // filename to avoid traversal and enforce authorization against metadata.
    const documentId = req.params.id || req.query.id;
    if (!isNonEmptyString(documentId)) {
      return res.status(400).json({ error: 'Document id is required' });
    }

    const doc = await getDocumentForRequest(documentId);
    if (!doc) {
      return res.status(404).json({ error: 'Document not found' });
    }

    if (!canAccessDocument(req.user, doc)) {
      return res.status(403).json({ error: 'You are not allowed to access this document' });
    }

    const filepath = resolveDocumentPath(doc.path);
    await fs.promises.access(filepath, fs.constants.R_OK);

    await db.logAction('file_download', req.user.id, `Downloaded ${doc.filename}`, req.ip);

    res.download(filepath, doc.filename);
  } catch (err) {
    const statusCode = err.code === 'ENOENT' ? 404 : 500;
    res.status(statusCode).json({ error: statusCode === 404 ? 'File not found' : 'Download failed' });
  }
}

router.get('/download', authenticateToken, handleDownload);
router.get('/download/:id', authenticateToken, handleDownload);

router.get('/list', authenticateToken, async (req, res) => {
  try {
    const query = {};

    // Non-admin users are pinned to their own department view. Admins can scope
    // the list explicitly for operational workflows.
    if (req.user.role === 'admin' && isNonEmptyString(req.query.department)) {
      query.department = req.query.department.trim();
    } else if (isNonEmptyString(req.user.department)) {
      query.department = req.user.department;
    }

    const documents = await db.findDocuments(query);
    const visibleDocuments = documents
      .filter((doc) => canAccessDocument(req.user, doc))
      .map((doc) => buildSafeDocument(doc));

    res.json({ documents: visibleDocuments });
  } catch (err) {
    res.status(500).json({ error: 'Failed to list documents' });
  }
});

router.delete('/:id', authenticateToken, async (req, res) => {
  try {
    const doc = await db.findDocumentById(req.params.id);
    if (!doc) {
      return res.status(404).json({ error: 'Document not found' });
    }

    if (!canDeleteDocument(req.user, doc)) {
      return res.status(403).json({ error: 'You are not allowed to delete this document' });
    }

    const filepath = resolveDocumentPath(doc.path);
    if (fs.existsSync(filepath)) {
      await fs.promises.unlink(filepath);
    }

    await db.Document.findByIdAndDelete(req.params.id);

    await db.logAction('file_delete', req.user.id, `Deleted ${doc.filename}`, req.ip);

    res.json({ message: 'Document deleted' });
  } catch (err) {
    res.status(500).json({ error: 'Delete failed' });
  }
});

module.exports = router;
