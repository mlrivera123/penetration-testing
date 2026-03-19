const mongoose = require('mongoose');

const MONGO_URI = process.env.MONGO_URI;

if (!MONGO_URI) {
  throw new Error('MONGO_URI environment variable is required');
}

mongoose.set('sanitizeFilter', true);
mongoose.set('strictQuery', true);

function escapeRegex(value) {
  // Search terms are escaped before being used in $regex so user input cannot
  // smuggle regex syntax that changes the intended search behavior.
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

const userSchema = new mongoose.Schema({
  email: { type: String, required: true, unique: true, lowercase: true, trim: true },
  password: { type: String, required: true },
  name: { type: String, required: true, trim: true, maxlength: 120 },
  role: { type: String, enum: ['employee', 'admin'], default: 'employee' },
  department: { type: String, trim: true, maxlength: 80 },
  phone: { type: String, trim: true, maxlength: 40 },
  isActive: { type: Boolean, default: true },
  // Sensitive fields stay excluded unless a code path explicitly opts in.
  apiKey: { type: String, select: false },
  resetToken: { type: String, select: false },
  preferences: { type: mongoose.Schema.Types.Mixed, default: {} }
}, {
  minimize: false,
  // Unknown fields should fail loudly instead of being silently persisted.
  strict: 'throw',
  timestamps: true
});

const documentSchema = new mongoose.Schema({
  title: { type: String, required: true, trim: true, maxlength: 200 },
  filename: { type: String, required: true },
  path: { type: String, required: true, select: false },
  mimetype: { type: String, required: true },
  size: { type: Number, required: true, min: 1 },
  uploadedBy: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  department: { type: String, trim: true, maxlength: 80 },
  confidential: { type: Boolean, default: false }
}, { timestamps: true });

const auditLogSchema = new mongoose.Schema({
  action: { type: String, required: true, trim: true, maxlength: 100 },
  userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
  details: { type: String, maxlength: 500 },
  ip: { type: String, maxlength: 80 }
}, { timestamps: true });

userSchema.index({ email: 1 }, { unique: true });
userSchema.index({ department: 1, role: 1, isActive: 1 });
documentSchema.index({ department: 1, confidential: 1, uploadedBy: 1 });
auditLogSchema.index({ createdAt: -1 });

const User = mongoose.model('User', userSchema);
const Document = mongoose.model('Document', documentSchema);
const AuditLog = mongoose.model('AuditLog', auditLogSchema);

async function connect() {
  try {
    await mongoose.connect(MONGO_URI, {
      autoIndex: process.env.NODE_ENV !== 'production',
      serverSelectionTimeoutMS: 5000
    });
    console.log('Connected to MongoDB');
  } catch (err) {
    console.error('MongoDB connection error:', err.message);
    process.exit(1);
  }
}

async function findUser(query) {
  return User.findOne(query).select('+apiKey +resetToken');
}

async function findUsers(query) {
  return User.find(query).select('-password -apiKey -resetToken');
}

async function createUser(userData) {
  const user = new User(userData);
  return user.save();
}

async function updateUser(userId, updateData) {
  // Updates always run through $set with validators so callers cannot replace
  // whole documents or bypass schema rules.
  return User.findByIdAndUpdate(
    userId,
    { $set: updateData },
    {
      new: true,
      runValidators: true
    }
  ).select('-password -apiKey -resetToken');
}

async function searchEmployees(filters) {
  const query = {};

  if (filters.name) {
    query.name = { $regex: escapeRegex(filters.name), $options: 'i' };
  }

  if (filters.department) {
    query.department = filters.department;
  }

  if (filters.role) {
    query.role = filters.role;
  }

  if (filters.isActive !== undefined) {
    query.isActive = filters.isActive;
  }

  return User.find(query).select('-password -apiKey -resetToken');
}

async function findDocuments(query) {
  return Document.find(query).select('-path').populate('uploadedBy', 'name email department role');
}

async function findDocumentById(documentId) {
  // File paths are only returned to handlers that need to serve/delete an
  // already-authorized document.
  return Document.findById(documentId).select('+path').populate('uploadedBy', 'name email department role');
}

async function logAction(action, userId, details, ip) {
  const log = new AuditLog({ action, userId, details, ip });
  return log.save();
}

module.exports = {
  connect,
  User,
  Document,
  AuditLog,
  findUser,
  findUsers,
  createUser,
  updateUser,
  searchEmployees,
  findDocuments,
  findDocumentById,
  logAction
};
