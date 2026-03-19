const mongoose = require('mongoose');

const MONGO_URI = 'mongodb://localhost:27017/employee_portal';

const userSchema = new mongoose.Schema({
  email: { type: String, required: true, unique: true },
  password: { type: String, required: true },
  name: { type: String, required: true },
  role: { type: String, default: 'employee' },
  department: String,
  phone: String,
  isActive: { type: Boolean, default: true },
  apiKey: String,
  resetToken: String,
  preferences: { type: mongoose.Schema.Types.Mixed, default: {} }
}, { timestamps: true });

const documentSchema = new mongoose.Schema({
  title: { type: String, required: true },
  filename: String,
  path: String,
  uploadedBy: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
  department: String,
  confidential: { type: Boolean, default: false }
}, { timestamps: true });

const auditLogSchema = new mongoose.Schema({
  action: String,
  userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
  details: String,
  ip: String
}, { timestamps: true });

const User = mongoose.model('User', userSchema);
const Document = mongoose.model('Document', documentSchema);
const AuditLog = mongoose.model('AuditLog', auditLogSchema);

async function connect() {
  try {
    await mongoose.connect(MONGO_URI);
    console.log('Connected to MongoDB');
  } catch (err) {
    console.error('MongoDB connection error:', err.message);
    process.exit(1);
  }
}

async function findUser(query) {
  return User.findOne(query);
}

async function findUsers(query) {
  return User.find(query);
}

async function createUser(userData) {
  const user = new User(userData);
  return user.save();
}

async function updateUser(userId, updateData) {
  return User.findByIdAndUpdate(userId, updateData, { new: true });
}

async function searchEmployees(filters) {
  const query = {};

  if (filters.name) {
    query.name = { $regex: filters.name, $options: 'i' };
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
  return Document.find(query).populate('uploadedBy', 'name email');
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
  logAction
};
