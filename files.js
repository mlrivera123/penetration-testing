const express = require('express');
const path = require('path');
const fs = require('fs');
const { v4: uuidv4 } = require('uuid');
const { authenticateToken } = require('./auth');
const db = require('./db');

const router = express.Router();

// path.resolve → absolute, canonical, no trailing slash. We'll compare
// every file path against this prefix (C-04 containment check).
const UPLOAD_DIR = path.resolve(__dirname, 'uploads');

if (!fs.existsSync(UPLOAD_DIR)) {
  fs.mkdirSync(UPLOAD_DIR, { recursive: true });
}

// ─── [M-02] Upload restrictions ───
// Extension allowlist blocks the easy stuff (.html/.svg stored XSS, .js,
// .sh). Extensions are trivially lied about — real content validation
// needs magic-byte inspection (the `file-type` package) — but this plus
// the size cap in server.js closes the disk-fill DoS and the casual
// malware-hosting case. UUID filenames already prevent path control.
const ALLOWED_EXT = new Set([
  '.pdf', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx',
  '.txt', '.csv', '.png', '.jpg', '.jpeg', '.gif'
]);

// ─── [C-04] Containment check: the core of the traversal fix ───
// path.resolve collapses `..` segments. If the result doesn't start with
// UPLOAD_DIR + separator, the input tried to escape.
//   resolve('/app/uploads', '../../etc/passwd')  → '/etc/passwd'
//   '/etc/passwd'.startsWith('/app/uploads/')    → false → reject
// The `+ path.sep` matters: without it, '/app/uploads-evil/x' would
// sneak past a startsWith('/app/uploads') check.
function safeResolve(filename) {
  const resolved = path.resolve(UPLOAD_DIR, filename);
  if (!resolved.startsWith(UPLOAD_DIR + path.sep)) {
    return null;
  }
  return resolved;
}

// ─── [H-02] Who may touch this document? ───
// Owner always; same-department for non-confidential; admin always.
// Centralized so list, download, and delete can't drift apart.
function canAccessDocument(user, doc) {
  if (user.role === 'admin') return true;
  if (String(doc.uploadedBy) === String(user.id)) return true;
  if (!doc.confidential && doc.department === user.department) return true;
  return false;
}

router.post('/upload', authenticateToken, async (req, res) => {
  try {
    if (!req.files || !req.files.document) {
      return res.status(400).json({ error: 'No file uploaded' });
    }

    const file = req.files.document;

    // [M-02] Normalize first. file.name is attacker-controlled; path.basename
    // strips any directory components before extname sees it. Lowercase so
    // `.PDF` doesn't bypass a lowercase allowlist.
    const ext = path.extname(path.basename(file.name)).toLowerCase();
    if (!ALLOWED_EXT.has(ext)) {
      return res.status(400).json({
        error: 'File type not permitted',
        allowed: Array.from(ALLOWED_EXT)
      });
    }
    // Size limit is enforced by express-fileupload config in server.js
    // (abortOnLimit:true kills the stream mid-transfer — we never get here
    // for oversized files).

    // UUID = 36 chars of [0-9a-f-], ext is from our allowlist → filename
    // is fully server-controlled. No user bytes in the filesystem path.
    const filename = uuidv4() + ext;
    const uploadPath = path.join(UPLOAD_DIR, filename);

    await file.mv(uploadPath);

    const doc = new db.Document({
      title: (typeof req.body.title === 'string' ? req.body.title : file.name).slice(0, 200),
      filename: filename,
      path: uploadPath,
      uploadedBy: req.user.id,
      // [H-02] Previously: req.body.department let users file documents
      // under OTHER departments → bypass the confidential filter by
      // uploading to the victim's dept. Now: your document belongs to
      // YOUR department (from the verified JWT). Admins can override.
      department: req.user.role === 'admin' && typeof req.body.department === 'string'
        ? req.body.department
        : req.user.department,
      confidential: req.body.confidential === 'true'
    });
    await doc.save();

    await db.logAction('file_upload', req.user.id, `Uploaded ${file.name} as ${filename}`, req.ip);

    // Don't echo doc.path (absolute server filesystem path) to the client.
    res.json({
      message: 'File uploaded successfully',
      document: {
        id: doc._id,
        title: doc.title,
        filename: doc.filename,
        department: doc.department,
        confidential: doc.confidential,
        createdAt: doc.createdAt
      }
    });
  } catch (err) {
    res.status(500).json({ error: 'Upload failed' });
  }
});

// ─── [C-04] The path-traversal fix: change the entire input model ───
//
// BEFORE: ?file=<anything> → path.join(UPLOAD_DIR, <anything>).
//         path.join happily resolves '..' →
//         ?file=../../../../etc/passwd → reads /etc/passwd.
//         ?file=../auth.js             → reads the JWT secret.
//         Any authenticated user could exfiltrate any file readable by
//         the Node process.
//
// AFTER:  /:id where id is a MongoDB ObjectId. The filesystem path is
//         looked up FROM THE DATABASE, not constructed from user input.
//         The attacker no longer controls any byte of the path.
//
// This is the correct fix pattern: don't sanitize the dangerous input —
// change the interface so the dangerous input doesn't exist.
//
// Breaking change: clients must migrate from ?file=<name> to /download/:id.
// The old route is intentionally NOT kept as a redirect — that would keep
// the attack surface alive.
router.get('/download/:id', authenticateToken, async (req, res) => {
  try {
    // Mongoose validates :id as an ObjectId. Garbage → CastError → 500
    // via errorHandler (which now reveals nothing, per M-04).
    const doc = await db.Document.findById(req.params.id);
    if (!doc) {
      return res.status(404).json({ error: 'Document not found' });
    }

    // [H-02] Enforce the confidential flag. Previously: any valid token
    // could download any file by guessing/enumerating filenames.
    if (!canAccessDocument(req.user, doc)) {
      // 404, not 403. 403 confirms "this ID exists but you can't have it"
      // — that's an enumeration oracle. 404 reveals nothing.
      return res.status(404).json({ error: 'Document not found' });
    }

    // Belt-and-suspenders. doc.filename was server-generated (uuid+ext),
    // so it SHOULD be safe — but if a future bug or a direct DB write ever
    // puts '../' into the filename column, this catches it. Defense in
    // depth means not trusting your own past self.
    const filepath = safeResolve(doc.filename);
    if (!filepath || !fs.existsSync(filepath)) {
      return res.status(404).json({ error: 'Document not found' });
    }

    await db.logAction('file_download', req.user.id, `Downloaded doc ${doc._id}`, req.ip);

    // Second arg is the filename the BROWSER shows in the save dialog.
    // Using doc.title (human-readable) instead of the UUID.
    res.download(filepath, path.basename(doc.title) + path.extname(doc.filename));
  } catch (err) {
    res.status(500).json({ error: 'Download failed' });
  }
});

// ─── [H-02] List: enforce confidential at the QUERY layer ───
// Previously: returned every document's metadata to every user. The
// `confidential` flag existed in the schema but was never checked — pure
// security theater. Now the filter is baked into the MongoDB query itself:
// the DB never returns rows you're not allowed to see, so there's nothing
// to accidentally leak in the response.
router.get('/list', authenticateToken, async (req, res) => {
  try {
    let query;
    if (req.user.role === 'admin') {
      query = {};  // admins see everything
    } else {
      // Non-admin sees: own uploads (any dept, any confidentiality)
      //              OR same-dept non-confidential.
      // mongoose.trusted because sanitizeFilter would otherwise strip $or.
      // This operator is server-authored — no user bytes inside it.
      const mongoose = require('mongoose');
      query = mongoose.trusted({
        $or: [
          { uploadedBy: req.user.id },
          { department: req.user.department, confidential: false }
        ]
      });
    }

    const documents = await db.Document.find(query)
      .select('-path')                       // absolute FS paths don't belong in API responses
      .populate('uploadedBy', 'name email')
      .sort({ createdAt: -1 })
      .limit(500)
      .lean();

    res.json({ documents });
  } catch (err) {
    res.status(500).json({ error: 'Failed to list documents' });
  }
});

// ─── [H-02] Delete: owner or admin only ───
// Previously: any authenticated user could delete any document. The intern
// could nuke the board deck. Now: same canAccessDocument policy as download,
// except we tighten further — you can't delete a same-dept doc you didn't
// upload. Read ≠ write.
router.delete('/:id', authenticateToken, async (req, res) => {
  try {
    const doc = await db.Document.findById(req.params.id);
    if (!doc) {
      return res.status(404).json({ error: 'Document not found' });
    }

    // Delete is stricter than read: owner or admin, full stop.
    const isOwner = String(doc.uploadedBy) === String(req.user.id);
    const isAdmin = req.user.role === 'admin';
    if (!isOwner && !isAdmin) {
      // Same 404-not-403 logic as download: don't confirm existence.
      return res.status(404).json({ error: 'Document not found' });
    }

    // [C-04 echo] doc.path was written by our own upload handler, but
    // validate containment anyway. If this check ever fails, something
    // has corrupted the DB — refuse to unlink, but still clean up the
    // orphaned DB row.
    const safePath = safeResolve(doc.filename);
    if (safePath && fs.existsSync(safePath)) {
      fs.unlinkSync(safePath);
    }
    await db.Document.deleteOne({ _id: doc._id });

    await db.logAction('file_delete', req.user.id, `Deleted doc ${doc._id} (${doc.title})`, req.ip);

    res.json({ message: 'Document deleted' });
  } catch (err) {
    res.status(500).json({ error: 'Delete failed' });
  }
});

module.exports = router;
