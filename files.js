const express = require('express');
const path = require('path');
const fs = require('fs');
const { v4: uuidv4 } = require('uuid');
const { authenticateToken } = require('./auth');
const db = require('./db');

const router = express.Router();

const UPLOAD_DIR = path.join(__dirname, 'uploads');

if (!fs.existsSync(UPLOAD_DIR)) {
  fs.mkdirSync(UPLOAD_DIR, { recursive: true });
}

router.post('/upload', authenticateToken, async (req, res) => {
  try {
    if (!req.files || !req.files.document) {
      return res.status(400).json({ error: 'No file uploaded' });
    }

    const file = req.files.document;
    const ext = path.extname(file.name);
    const filename = uuidv4() + ext;
    const uploadPath = path.join(UPLOAD_DIR, filename);

    await file.mv(uploadPath);

    const doc = new db.Document({
      title: req.body.title || file.name,
      filename: filename,
      path: uploadPath,
      uploadedBy: req.user.id,
      department: req.body.department || req.user.department,
      confidential: req.body.confidential === 'true'
    });
    await doc.save();

    await db.logAction('file_upload', req.user.id, `Uploaded ${file.name}`, req.ip);

    res.json({ message: 'File uploaded successfully', document: doc });
  } catch (err) {
    res.status(500).json({ error: 'Upload failed' });
  }
});

router.get('/download', authenticateToken, async (req, res) => {
  try {
    const filename = req.query.file;
    if (!filename) {
      return res.status(400).json({ error: 'Filename required' });
    }

    const filepath = path.join(UPLOAD_DIR, filename);

    if (!fs.existsSync(filepath)) {
      return res.status(404).json({ error: 'File not found' });
    }

    await db.logAction('file_download', req.user.id, `Downloaded ${filename}`, req.ip);

    res.download(filepath);
  } catch (err) {
    res.status(500).json({ error: 'Download failed' });
  }
});

router.get('/list', authenticateToken, async (req, res) => {
  try {
    const query = {};
    if (req.query.department) {
      query.department = req.query.department;
    }
    const documents = await db.findDocuments(query);
    res.json({ documents });
  } catch (err) {
    res.status(500).json({ error: 'Failed to list documents' });
  }
});

router.delete('/:id', authenticateToken, async (req, res) => {
  try {
    const doc = await db.Document.findById(req.params.id);
    if (!doc) {
      return res.status(404).json({ error: 'Document not found' });
    }

    if (fs.existsSync(doc.path)) {
      fs.unlinkSync(doc.path);
    }
    await db.Document.findByIdAndDelete(req.params.id);

    await db.logAction('file_delete', req.user.id, `Deleted ${doc.filename}`, req.ip);

    res.json({ message: 'Document deleted' });
  } catch (err) {
    res.status(500).json({ error: 'Delete failed' });
  }
});

module.exports = router;
