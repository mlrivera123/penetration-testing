const mongoose = require('mongoose');

// ─── [C-02] Global NoSQL operator-injection guard ───
// sanitizeFilter: true causes Mongoose to strip any key beginning with `$`
// from query filter objects BEFORE they reach MongoDB. This means
// `findOne({ email: {$ne: null} })` becomes `findOne({ email: {} })`,
// which matches nothing — the auth-bypass payload is neutralised at the
// ORM boundary regardless of whether the call site remembered to type-check.
//
// This is defense-in-depth: server.js ALSO type-checks at each call site.
// Either layer alone closes C-02; both together survive a regression in one.
//
// Trade-off: legitimate server-authored operators (like the $regex in
// searchEmployees below) must now be wrapped in `mongoose.trusted()` to
// pass through. That's the correct cost — it forces every operator use
// to be an explicit, auditable decision.
mongoose.set('sanitizeFilter', true);

const MONGO_URI = 'mongodb://localhost:27017/employee_portal';

const userSchema = new mongoose.Schema({
  email: { type: String, required: true, unique: true },
  // ─── [C-05/C-06] select:false = excluded from every query unless the
  // caller writes .select('+password'). Secure-by-default: a dev who
  // writes User.find({}) tomorrow cannot accidentally leak hashes. The
  // login handler is the ONLY place that needs +password, and it says so
  // explicitly. ───
  password: { type: String, required: true, select: false },
  name: { type: String, required: true },
  // enum constrains role at the schema layer. Even if a future mass-
  // assignment bug reappears, {"role":"superadmin"} fails validation.
  role: { type: String, enum: ['employee', 'manager', 'admin'], default: 'employee' },
  department: String,
  phone: String,
  isActive: { type: Boolean, default: true },
  apiKey: { type: String, select: false },
  // ─── [M-03] resetToken now stores SHA-256(rawToken), not the raw value.
  // A DB dump yields hashes that can't be submitted to the reset endpoint.
  // Expiry bounds the window — previously a requested-but-unused token
  // was valid forever. ───
  resetToken:       { type: String, select: false },
  resetTokenExpiry: { type: Date,   select: false },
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

// ─── [M-01] Escape user input before it becomes a regex pattern ───
// Before: filters.name went straight into $regex. `^(a+)+$` against a
// 30-char non-matching string = exponential backtracking = one MongoDB
// thread pinned at 100% for minutes. A handful of concurrent requests
// exhausts the connection pool. After escaping, every metachar is a
// literal — `^(a+)+$` searches for the literal text "^(a+)+$". Linear time.
function escapeRegex(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

async function searchEmployees(filters) {
  const query = {};

  // Every filter gets typeof === 'string'. Express qs parses
  // ?department[$ne]=x into {department:{$ne:"x"}} — typeof that is
  // 'object', so it's silently dropped here. sanitizeFilter would also
  // catch it downstream; this just fails cleaner.
  if (typeof filters.name === 'string' && filters.name.length > 0) {
    // Length cap: a 10KB "name" still costs O(n) per document scanned,
    // even with a linear regex. 100 chars is generous for a name search.
    const safe = escapeRegex(filters.name.slice(0, 100));
    query.name = mongoose.trusted({ $regex: safe, $options: 'i' });
  }

  if (typeof filters.department === 'string') {
    query.department = filters.department;
  }

  if (typeof filters.role === 'string') {
    query.role = filters.role;
  }

  // select:false on the schema already hides password/apiKey/resetToken.
  // The explicit .select() here is now redundant but kept as documentation
  // of intent — if someone removes select:false from the schema, this
  // still holds.
  return User.find(query)
    .select('-password -apiKey -resetToken -resetTokenExpiry')
    .limit(500)   // unbounded result sets are their own DoS vector
    .lean();
}

async function findDocuments(query) {
  return Document.find(query).populate('uploadedBy', 'name email');
}

// ─── [L-02] Sanitize at the sink, not at every call site ───
// Caller passes `Failed login for ${email}` where email is attacker-
// controlled. CR/LF lets them forge fake entries; control chars break
// terminal log viewers; unbounded length fills disk. Fixing it HERE
// means every current and future caller is covered — nobody has to
// remember to sanitize before calling logAction.
function sanitizeLogField(v) {
  if (v == null) return v;
  return String(v)
    .replace(/[\r\n\t\x00-\x1f\x7f]/g, ' ')  // CR, LF, tab, C0 controls, DEL → space
    .slice(0, 500);                           // bound storage per entry
}

async function logAction(action, userId, details, ip) {
  const log = new AuditLog({
    action:  sanitizeLogField(action),
    userId,                              // ObjectId — never user-controlled text
    details: sanitizeLogField(details),
    ip:      sanitizeLogField(ip)        // req.ip is derived, but X-Forwarded-For
                                         // can contain garbage — sanitize anyway
  });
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
