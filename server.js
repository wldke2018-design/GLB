require('dotenv').config();
const express = require('express');
const path = require('path');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const helmet = require('helmet');
const { readDb, writeDb, seedAdminFromEnv, sanitizeUser } = require('./db');

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'fallback_dev_secret_change_me';

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: '15mb' }));
app.use(express.static(path.join(__dirname, 'public')));

// Ensure Admin is seeded on cold start
app.use(async (req, res, next) => {
  try {
    await seedAdminFromEnv();
    next();
  } catch (err) {
    console.error('[DB Init Error]', err);
    res.status(500).json({ error: 'Database initialization failed.' });
  }
});

/* =========================================================================
   HELPERS & MIDDLEWARE
   ========================================================================= */
function generateAccountCode(existingUsers) {
  let code;
  do {
    const num = Math.floor(100000 + Math.random() * 900000);
    code = `GLB-${num}`;
  } while (existingUsers.some(u => u.accountCode === code));
  return code;
}

function generateValidVisaCard() {
  const digits = [4, 5, 3, 2];
  while (digits.length < 15) {
    digits.push(Math.floor(Math.random() * 10));
  }
  let sum = 0;
  for (let i = 0; i < 15; i++) {
    let val = digits[14 - i];
    if (i % 2 === 0) {
      val *= 2;
      if (val > 9) val -= 9;
    }
    sum += val;
  }
  const checkDigit = (10 - (sum % 10)) % 10;
  digits.push(checkDigit);
  const formattedPan = digits.join('').replace(/(.{4})/g, '$1 ').trim();

  const now = new Date();
  const expMonth = String(Math.floor(1 + Math.random() * 12)).padStart(2, '0');
  const expYear = String((now.getFullYear() + 4) % 100).padStart(2, '0');
  const cvv = String(Math.floor(100 + Math.random() * 900));

  return { pan: formattedPan, expiry: `${expMonth}/${expYear}`, cvv };
}

function signToken(user) {
  return jwt.sign({ id: user.id, role: user.role }, JWT_SECRET, { expiresIn: '7d' });
}

async function requireAuth(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'Authentication required.' });

  try {
    const payload = jwt.verify(token, JWT_SECRET);
    const db = await readDb();
    const user = db.users.find(u => u.id === payload.id);
    if (!user) return res.status(401).json({ error: 'Session invalid.' });
    req.user = user;
    req.db = db;
    next();
  } catch (err) {
    return res.status(401).json({ error: 'Session expired or invalid.' });
  }
}

function requireAdmin(req, res, next) {
  if (!req.user || req.user.role !== 'admin') {
    return res.status(403).json({ error: 'Admin privileges required.' });
  }
  next();
}

function verifyPin(user, pin) {
  return typeof pin === 'string' && bcrypt.compareSync(pin.trim(), user.pinHash);
}

/* =========================================================================
   AUTH ROUTES
   ========================================================================= */
app.post('/api/auth/register', async (req, res) => {
  const { name, email, password, pin, countryCode } = req.body || {};
  if (!name || !email || !password || !pin || !countryCode) {
    return res.status(400).json({ error: 'All fields are required.' });
  }
  if (String(password).length < 6) {
    return res.status(400).json({ error: 'Password must be at least 6 characters.' });
  }
  if (!/^\d{4}$/.test(String(pin).trim())) {
    return res.status(400).json({ error: 'Transaction PIN must be exactly 4 digits.' });
  }

  const db = await readDb();
  const normalizedEmail = String(email).trim().toLowerCase();
  if (db.users.some(u => u.email.toLowerCase() === normalizedEmail)) {
    return res.status(409).json({ error: 'An account with this email already exists.' });
  }

  const newUser = {
    id: 'usr_' + Date.now(),
    name: String(name).trim(),
    email: normalizedEmail,
    passwordHash: bcrypt.hashSync(String(password), 10),
    pinHash: bcrypt.hashSync(String(pin).trim(), 10),
    countryCode: String(countryCode).trim().toUpperCase(),
    accountCode: generateAccountCode(db.users),
    role: 'user',
    balanceUSD: 0.0,
    kycStatus: 'UNVERIFIED',
    kycNote: '',
    kycDocs: null,
    card: {
      status: 'LOCKED',
      frozen: false,
      balanceUSD: 0.0,
      pan: '',
      expiry: '',
      cvv: '',
      activatedAt: null,
      transactions: []
    },
    createdAt: new Date().toISOString()
  };

  db.users.push(newUser);
  await writeDb(db);

  const token = signToken(newUser);
  res.status(201).json({ token, user: sanitizeUser(newUser) });
});

app.post('/api/auth/login', async (req, res) => {
  const { email, password } = req.body || {};
  if (!email || !password) {
    return res.status(400).json({ error: 'Email and password are required.' });
  }
  const db = await readDb();
  const normalizedEmail = String(email).trim().toLowerCase();
  const user = db.users.find(u => u.email.toLowerCase() === normalizedEmail);
  if (!user || !bcrypt.compareSync(String(password), user.passwordHash)) {
    return res.status(401).json({ error: 'Invalid email or password.' });
  }
  const token = signToken(user);
  res.json({ token, user: sanitizeUser(user) });
});

app.get('/api/auth/me', requireAuth, (req, res) => {
  const { db, user } = req;
  if (user.role === 'admin') {
    return res.json({
      user: sanitizeUser(user),
      cryptoWallets: db.cryptoWallets,
      users: db.users.filter(u => u.role === 'user').map(sanitizeUser),
      deposits: db.deposits,
      withdrawals: db.withdrawals,
      ledger: db.ledger
    });
  }

  res.json({
    user: sanitizeUser(user),
    cryptoWallets: db.cryptoWallets,
    deposits: db.deposits.filter(d => d.userId === user.id),
    withdrawals: db.withdrawals.filter(w => w.userId === user.id),
    ledger: db.ledger.filter(l => l.userId === user.id)
  });
});

/* =========================================================================
   PUBLIC EXTERNAL PAYMENT PORTAL
   ========================================================================= */
app.post('/api/public/pay', async (req, res) => {
  const { email, code, senderName, amount, method, note } = req.body || {};
  const amt = Number(amount);
  if (!email || !code || !senderName || !Number.isFinite(amt) || amt < 1) {
    return res.status(400).json({ error: 'Valid recipient details, sender name, and amount (>= $1) are required.' });
  }

  const db = await readDb();
  const normalizedEmail = String(email).trim().toLowerCase();
  const normalizedCode = String(code).trim().toUpperCase();
  const recipient = db.users.find(
    u => u.role === 'user' && u.email.toLowerCase() === normalizedEmail && u.accountCode === normalizedCode
  );
  if (!recipient) {
    return res.status(404).json({ error: 'No user matches that Email + Unique Account Code combination.' });
  }

  const cleanNote = String(note || '').trim() || 'Remote Work / Client Remittance';
  const cleanSender = String(senderName).trim();

  if (method === 'INSTANT_VERIFIED') {
    recipient.balanceUSD = Number((recipient.balanceUSD + amt).toFixed(2));
    db.ledger.unshift({
      id: 'TXN-' + Math.floor(1000 + Math.random() * 9000),
      userId: recipient.id,
      type: 'INCOMING_PAYMENT',
      title: `Payment from ${cleanSender}`,
      subtitle: `${cleanNote} · via ${recipient.accountCode}`,
      amountUSD: amt,
      direction: 'CREDIT',
      status: 'COMPLETED',
      createdAt: new Date().toISOString()
    });
    await writeDb(db);
    return res.json({ message: `Sent $${amt.toFixed(2)} to ${recipient.name} (${recipient.accountCode}).` });
  }

  db.deposits.unshift({
    id: 'DEP-' + Math.floor(1000 + Math.random() * 9000),
    userId: recipient.id,
    asset: 'USDT_TRC20',
    network: 'External Client Crypto Remittance',
    amountUSD: amt,
    txid: `EXT-${cleanSender.toUpperCase().replace(/\s+/g, '')}-${Date.now()}`,
    purpose: `Client Payment from ${cleanSender}: ${cleanNote}`,
    proofImg: null,
    status: 'PENDING',
    note: '',
    createdAt: new Date().toISOString()
  });
  await writeDb(db);
  return res.json({ message: `Payment submitted to Admin verification queue for ${recipient.name}.` });
});

/* =========================================================================
   USER ROUTES
   ========================================================================= */
app.post('/api/transfers/p2p', requireAuth, async (req, res) => {
  const { db, user } = req;
  const { email, code, amount, note, pin } = req.body || {};
  if (!verifyPin(user, pin)) {
    return res.status(403).json({ error: 'Invalid 4-digit Transaction PIN.' });
  }

  const amt = Number(amount);
  if (!Number.isFinite(amt) || amt <= 0 || amt > user.balanceUSD) {
    return res.status(400).json({ error: 'Insufficient USD wallet balance.' });
  }

  const normalizedEmail = String(email || '').trim().toLowerCase();
  const normalizedCode = String(code || '').trim().toUpperCase();
  const recipient = db.users.find(
    u => u.role === 'user' && u.email.toLowerCase() === normalizedEmail && u.accountCode === normalizedCode
  );
  if (!recipient) {
    return res.status(404).json({ error: 'Recipient Email & Account Code do not match any user.' });
  }
  if (recipient.id === user.id) {
    return res.status(400).json({ error: 'You cannot transfer to your own account.' });
  }

  const cleanNote = String(note || '').trim() || 'Peer Transfer';
  user.balanceUSD = Number((user.balanceUSD - amt).toFixed(2));
  recipient.balanceUSD = Number((recipient.balanceUSD + amt).toFixed(2));
  const now = new Date().toISOString();

  db.ledger.unshift(
    {
      id: 'TXN-' + Math.floor(1000 + Math.random() * 9000),
      userId: user.id,
      type: 'P2P_SENT',
      title: `Sent to ${recipient.name} (${recipient.accountCode})`,
      subtitle: cleanNote,
      amountUSD: amt,
      direction: 'DEBIT',
      status: 'COMPLETED',
      createdAt: now
    },
    {
      id: 'TXN-' + Math.floor(1000 + Math.random() * 9000),
      userId: recipient.id,
      type: 'P2P_RECEIVED',
      title: `Received from ${user.name} (${user.accountCode})`,
      subtitle: cleanNote,
      amountUSD: amt,
      direction: 'CREDIT',
      status: 'COMPLETED',
      createdAt: now
    }
  );

  await writeDb(db);
  res.json({ message: `Transferred $${amt.toFixed(2)} to ${recipient.name}.` });
});

app.post('/api/deposits', requireAuth, async (req, res) => {
  const { db, user } = req;
  const { asset, amount, purpose, txid, proofImg } = req.body || {};
  const amt = Number(amount);
  const walletInfo = db.cryptoWallets[asset];
  if (!walletInfo || !Number.isFinite(amt) || amt < 10) {
    return res.status(400).json({ error: 'Valid asset and amount (>= $10) are required.' });
  }

  db.deposits.unshift({
    id: 'DEP-' + Math.floor(1000 + Math.random() * 9000),
    userId: user.id,
    asset,
    network: walletInfo.network,
    amountUSD: amt,
    txid: txid ? String(txid).trim() : 'Manual / Screenshot',
    purpose: String(purpose || 'Wallet Top-up'),
    proofImg: proofImg || null,
    status: 'PENDING',
    note: '',
    createdAt: new Date().toISOString()
  });

  await writeDb(db);
  res.status(201).json({ message: 'Deposit submitted! Awaiting Admin verification.' });
});

app.post('/api/card/activate', requireAuth, async (req, res) => {
  const { db, user } = req;
  const { pin } = req.body || {};
  if (!verifyPin(user, pin)) {
    return res.status(403).json({ error: 'Invalid 4-digit Transaction PIN.' });
  }
  if (user.card.status !== 'LOCKED') {
    return res.status(400).json({ error: 'Card is already pending activation or active.' });
  }
  if (user.balanceUSD < 50) {
    return res.status(400).json({ error: 'Insufficient wallet balance ($50.00 required).' });
  }

  user.balanceUSD = Number((user.balanceUSD - 50).toFixed(2));
  user.card.balanceUSD = 50.0;
  user.card.status = 'PENDING_ACTIVATION';
  db.ledger.unshift({
    id: 'TXN-' + Math.floor(1000 + Math.random() * 9000),
    userId: user.id,
    type: 'CARD_ACTIVATION',
    title: 'Global LINKBANK Virtual Visa Activation',
    subtitle: '$50.00 initial card funding reserved',
    amountUSD: 50.0,
    direction: 'DEBIT',
    status: 'PENDING',
    createdAt: new Date().toISOString()
  });

  await writeDb(db);
  res.json({ message: '$50.00 submitted! Card is now awaiting Admin activation.' });
});

app.post('/api/card/reveal', requireAuth, (req, res) => {
  const { user } = req;
  const { pin } = req.body || {};
  if (!verifyPin(user, pin)) {
    return res.status(403).json({ error: 'Invalid 4-digit Transaction PIN.' });
  }
  res.json({ pan: user.card.pan, expiry: user.card.expiry, cvv: user.card.cvv });
});

app.post('/api/card/freeze', requireAuth, async (req, res) => {
  const { db, user } = req;
  user.card.frozen = !user.card.frozen;
  await writeDb(db);
  res.json({ frozen: user.card.frozen, message: user.card.frozen ? 'Virtual Visa Card frozen.' : 'Virtual Visa Card unfrozen.' });
});

app.post('/api/card/topup', requireAuth, async (req, res) => {
  const { db, user } = req;
  const { amount, pin } = req.body || {};
  if (!verifyPin(user, pin)) {
    return res.status(403).json({ error: 'Invalid 4-digit Transaction PIN.' });
  }
  const amt = Number(amount);
  if (!Number.isFinite(amt) || amt <= 0 || amt > user.balanceUSD) {
    return res.status(400).json({ error: 'Insufficient main USD wallet balance.' });
  }

  user.balanceUSD = Number((user.balanceUSD - amt).toFixed(2));
  user.card.balanceUSD = Number((user.card.balanceUSD + amt).toFixed(2));
  user.card.transactions.unshift({
    id: 'CTX-' + Math.floor(1000 + Math.random() * 9000),
    merchant: 'Wallet to Visa Top-Up',
    type: 'CREDIT',
    amountUSD: amt,
    status: 'COMPLETED',
    createdAt: new Date().toISOString()
  });

  await writeDb(db);
  res.json({ message: `Added $${amt.toFixed(2)} to your Virtual Visa Card.` });
});

app.post('/api/card/withdraw', requireAuth, async (req, res) => {
  const { db, user } = req;
  const { amount, pin } = req.body || {};
  if (!verifyPin(user, pin)) {
    return res.status(403).json({ error: 'Invalid 4-digit Transaction PIN.' });
  }
  const amt = Number(amount);
  if (!Number.isFinite(amt) || amt <= 0 || amt > user.card.balanceUSD) {
    return res.status(400).json({ error: 'Insufficient Virtual Visa Card balance.' });
  }

  user.card.balanceUSD = Number((user.card.balanceUSD - amt).toFixed(2));
  user.balanceUSD = Number((user.balanceUSD + amt).toFixed(2));
  user.card.transactions.unshift({
    id: 'CTX-' + Math.floor(1000 + Math.random() * 9000),
    merchant: 'Visa Card to Main Wallet',
    type: 'DEBIT',
    amountUSD: amt,
    status: 'COMPLETED',
    createdAt: new Date().toISOString()
  });
  db.ledger.unshift({
    id: 'TXN-' + Math.floor(1000 + Math.random() * 9000),
    userId: user.id,
    type: 'CARD_WITHDRAW',
    title: 'Transfer from Virtual Visa to Wallet',
    subtitle: `Card •••• ${user.card.pan ? user.card.pan.slice(-4) : 'VISA'}`,
    amountUSD: amt,
    direction: 'CREDIT',
    status: 'COMPLETED',
    createdAt: new Date().toISOString()
  });

  await writeDb(db);
  res.json({ message: `Transferred $${amt.toFixed(2)} from your Virtual Visa Card to your main wallet.` });
});

app.post('/api/withdrawals', requireAuth, async (req, res) => {
  const { db, user } = req;
  const { methodType, countryCode, countryName, localCurrency, estimatedLocal, amount, payoutDetails, pin } = req.body || {};
  if (!verifyPin(user, pin)) {
    return res.status(403).json({ error: 'Invalid 4-digit Transaction PIN.' });
  }
  const amt = Number(amount);
  if (!Number.isFinite(amt) || amt < 5 || amt > user.balanceUSD) {
    return res.status(400).json({ error: 'Invalid amount or insufficient USD balance (min $5).' });
  }

  user.balanceUSD = Number((user.balanceUSD - amt).toFixed(2));
  const wdId = 'WDR-' + Math.floor(1000 + Math.random() * 9000);
  db.withdrawals.unshift({
    id: wdId,
    userId: user.id,
    methodType,
    countryCode,
    countryName,
    localCurrency,
    estimatedLocal,
    amountUSD: amt,
    feeUSD: 0,
    netUSD: amt,
    payoutDetails: payoutDetails || {},
    status: 'PENDING',
    adminRef: '',
    createdAt: new Date().toISOString()
  });

  db.ledger.unshift({
    id: 'TXN-' + Math.floor(1000 + Math.random() * 9000),
    userId: user.id,
    type: 'WITHDRAWAL',
    title: `Withdrawal (${countryName})`,
    subtitle: `${wdId} · ${estimatedLocal}`,
    amountUSD: amt,
    direction: 'DEBIT',
    status: 'PENDING',
    createdAt: new Date().toISOString()
  });

  await writeDb(db);
  res.status(201).json({ message: 'Withdrawal submitted! Admin Desk will process your payout shortly.' });
});

app.post('/api/kyc', requireAuth, async (req, res) => {
  const { db, user } = req;
  const { idFront, idBack, selfieWithId } = req.body || {};
  if (!idFront || !idBack || !selfieWithId) {
    return res.status(400).json({ error: 'All 3 KYC images (ID Front, ID Back, Selfie with ID) are required.' });
  }

  user.kycDocs = {
    idFront,
    idBack,
    selfieWithId,
    submittedAt: new Date().toISOString()
  };
  user.kycStatus = 'PENDING';
  user.kycNote = '';

  await writeDb(db);
  res.json({ message: 'KYC documents uploaded! Admin will review them shortly.' });
});

/* =========================================================================
   ADMIN ROUTES
   ========================================================================= */
app.post('/api/admin/deposits/:id/approve', requireAuth, requireAdmin, async (req, res) => {
  const { db } = req;
  const dep = db.deposits.find(d => d.id === req.params.id);
  if (!dep || dep.status !== 'PENDING') {
    return res.status(404).json({ error: 'Pending deposit not found.' });
  }
  const user = db.users.find(u => u.id === dep.userId);
  if (!user) return res.status(404).json({ error: 'User not found.' });

  dep.status = 'APPROVED';
  if (dep.purpose.includes('Activation') && dep.amountUSD >= 50 && user.card.status === 'LOCKED') {
    user.card.balanceUSD = Number((user.card.balanceUSD + 50).toFixed(2));
    user.card.status = 'PENDING_ACTIVATION';
    const rem = Number((dep.amountUSD - 50).toFixed(2));
    if (rem > 0) user.balanceUSD = Number((user.balanceUSD + rem).toFixed(2));
  } else {
    user.balanceUSD = Number((user.balanceUSD + dep.amountUSD).toFixed(2));
  }

  db.ledger.unshift({
    id: 'TXN-' + Math.floor(1000 + Math.random() * 9000),
    userId: user.id,
    type: 'CRYPTO_DEPOSIT',
    title: `Crypto Deposit Approved (${dep.network})`,
    subtitle: `${dep.id} · ${dep.purpose}`,
    amountUSD: dep.amountUSD,
    direction: 'CREDIT',
    status: 'COMPLETED',
    createdAt: new Date().toISOString()
  });

  await writeDb(db);
  res.json({ message: `Approved $${dep.amountUSD.toFixed(2)} deposit for ${user.name}.` });
});

app.post('/api/admin/deposits/:id/decline', requireAuth, requireAdmin, async (req, res) => {
  const { db } = req;
  const dep = db.deposits.find(d => d.id === req.params.id);
  if (!dep || dep.status !== 'PENDING') {
    return res.status(404).json({ error: 'Pending deposit not found.' });
  }
  dep.status = 'DECLINED';
  dep.note = 'Transaction hash could not be confirmed on-chain.';
  await writeDb(db);
  res.json({ message: 'Deposit declined.' });
});

app.post('/api/admin/cards/:userId/activate', requireAuth, requireAdmin, async (req, res) => {
  const { db } = req;
  const user = db.users.find(u => u.id === req.params.userId && u.role === 'user');
  if (!user) return res.status(404).json({ error: 'User not found.' });

  const generated = generateValidVisaCard();
  user.card.status = 'ACTIVE';
  user.card.pan = generated.pan;
  user.card.expiry = generated.expiry;
  user.card.cvv = generated.cvv;
  user.card.activatedAt = new Date().toISOString();
  user.card.transactions.unshift({
    id: 'CTX-' + Math.floor(1000 + Math.random() * 9000),
    merchant: 'Global LINKBANK Visa Activation Funding',
    type: 'CREDIT',
    amountUSD: 50.0,
    status: 'COMPLETED',
    createdAt: new Date().toISOString()
  });

  const pendingTx = db.ledger.find(l => l.userId === user.id && l.type === 'CARD_ACTIVATION' && l.status === 'PENDING');
  if (pendingTx) pendingTx.status = 'COMPLETED';

  await writeDb(db);
  res.json({ message: `Generated & Activated Visa Card (${generated.pan}) for ${user.name}.` });
});

app.post('/api/admin/cards/:userId/transaction', requireAuth, requireAdmin, async (req, res) => {
  const { db } = req;
  const { merchant, type, amount } = req.body || {};
  const amt = Number(amount);
  const user = db.users.find(u => u.id === req.params.userId && u.role === 'user');
  if (!user) return res.status(404).json({ error: 'User not found.' });
  if (!merchant || !['DEBIT', 'CREDIT'].includes(type) || !Number.isFinite(amt) || amt <= 0) {
    return res.status(400).json({ error: 'Valid merchant, type, and amount are required.' });
  }
  if (type === 'DEBIT' && amt > user.card.balanceUSD) {
    return res.status(400).json({ error: 'Amount exceeds user card balance.' });
  }

  user.card.balanceUSD = Number((type === 'DEBIT' ? user.card.balanceUSD - amt : user.card.balanceUSD + amt).toFixed(2));
  user.card.transactions.unshift({
    id: 'CTX-' + Math.floor(1000 + Math.random() * 9000),
    merchant: String(merchant).trim(),
    type,
    amountUSD: amt,
    status: 'COMPLETED',
    createdAt: new Date().toISOString()
  });
  db.ledger.unshift({
    id: 'TXN-' + Math.floor(1000 + Math.random() * 9000),
    userId: user.id,
    type: 'CARD_SPEND',
    title: `Visa Card: ${String(merchant).trim()}`,
    subtitle: `Card •••• ${user.card.pan.slice(-4)}`,
    amountUSD: amt,
    direction: type,
    status: 'COMPLETED',
    createdAt: new Date().toISOString()
  });

  await writeDb(db);
  res.json({ message: `Logged ${type} of $${amt.toFixed(2)} on ${user.name}'s Visa card.` });
});

app.post('/api/admin/withdrawals/:id/paid', requireAuth, requireAdmin, async (req, res) => {
  const { db } = req;
  const w = db.withdrawals.find(x => x.id === req.params.id);
  if (!w || w.status !== 'PENDING') {
    return res.status(404).json({ error: 'Pending withdrawal not found.' });
  }
  w.status = 'PAID';
  w.adminRef = 'SETTLED-' + Math.floor(100000 + Math.random() * 900000);
  const tx = db.ledger.find(l => l.userId === w.userId && l.subtitle.includes(w.id));
  if (tx) tx.status = 'COMPLETED';

  await writeDb(db);
  res.json({ message: `Withdrawal ${w.id} marked as PAID.` });
});

app.post('/api/admin/withdrawals/:id/decline', requireAuth, requireAdmin, async (req, res) => {
  const { db } = req;
  const w = db.withdrawals.find(x => x.id === req.params.id);
  if (!w || w.status !== 'PENDING') {
    return res.status(404).json({ error: 'Pending withdrawal not found.' });
  }
  const u = db.users.find(x => x.id === w.userId);
  w.status = 'DECLINED';
  if (u) {
    u.balanceUSD = Number((u.balanceUSD + w.amountUSD).toFixed(2));
    db.ledger.unshift({
      id: 'TXN-' + Math.floor(1000 + Math.random() * 9000),
      userId: u.id,
      type: 'WITHDRAWAL_REFUND',
      title: `Refund: Declined Withdrawal (${w.id})`,
      subtitle: 'Funds returned to USD wallet',
      amountUSD: w.amountUSD,
      direction: 'CREDIT',
      status: 'COMPLETED',
      createdAt: new Date().toISOString()
    });
  }

  await writeDb(db);
  res.json({ message: `Withdrawal declined & $${w.amountUSD.toFixed(2)} refunded to user.` });
});

app.post('/api/admin/kyc/:userId/approve', requireAuth, requireAdmin, async (req, res) => {
  const { db } = req;
  const u = db.users.find(x => x.id === req.params.userId && x.role === 'user');
  if (!u) return res.status(404).json({ error: 'User not found.' });
  u.kycStatus = 'VERIFIED';
  u.kycNote = '';
  await writeDb(db);
  res.json({ message: `KYC Verified for ${u.name}.` });
});

app.post('/api/admin/kyc/:userId/reject', requireAuth, requireAdmin, async (req, res) => {
  const { db } = req;
  const u = db.users.find(x => x.id === req.params.userId && x.role === 'user');
  if (!u) return res.status(404).json({ error: 'User not found.' });
  u.kycStatus = 'REJECTED';
  u.kycNote = 'Document glare or mismatch detected. Please re-upload clear photos of your ID front, back, and selfie holding ID.';
  await writeDb(db);
  res.json({ message: `KYC Rejected for ${u.name}.` });
});

app.put('/api/admin/wallets', requireAuth, requireAdmin, async (req, res) => {
  const { db } = req;
  const { wallets } = req.body || {};
  if (!wallets || typeof wallets !== 'object') {
    return res.status(400).json({ error: 'Invalid wallet payload.' });
  }
  Object.keys(db.cryptoWallets).forEach(key => {
    if (wallets[key] && typeof wallets[key] === 'string' && wallets[key].trim()) {
      db.cryptoWallets[key].address = wallets[key].trim();
    }
  });
  await writeDb(db);
  res.json({ message: 'Platform crypto deposit addresses updated.' });
});

if (require.main === module) {
  app.listen(PORT, () => {
    console.log(`GLOBAL LINKBANK live server running at http://localhost:${PORT}`);
  });
}

module.exports = app;
