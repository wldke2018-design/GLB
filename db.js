const fs = require('fs');
const path = require('path');
const bcrypt = require('bcryptjs');

const DATA_DIR = path.join(__dirname, 'data');
const DB_PATH = path.join(DATA_DIR, 'db.json');

const INITIAL_DB = {
  cryptoWallets: {
    BTC: { network: 'Bitcoin Mainnet', address: 'bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh' },
    USDT_TRC20: { network: 'USDT (TRON - TRC20)', address: 'TQn9Y2khEsLJW1ChVWFMSMeRDow5KcbLSE' },
    USDT_ERC20: { network: 'USDT (Ethereum - ERC20)', address: '0x71C7656EC7ab88b098defB751B7401B5f6d8976F' },
    WLD: { network: 'WLD (World Chain / Optimism)', address: '0x95222290DD7278Aa3Ddd389Cc1E1d165CC4BAfe5' }
  },
  users: [],
  deposits: [],
  withdrawals: [],
  ledger: []
};

function ensureDb() {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
  if (!fs.existsSync(DB_PATH)) {
    fs.writeFileSync(DB_PATH, JSON.stringify(INITIAL_DB, null, 2), 'utf8');
  }
}

function readDb() {
  ensureDb();
  const raw = fs.readFileSync(DB_PATH, 'utf8');
  return JSON.parse(raw);
}

function writeDb(data) {
  ensureDb();
  const tmpPath = DB_PATH + '.tmp';
  fs.writeFileSync(tmpPath, JSON.stringify(data, null, 2), 'utf8');
  fs.renameSync(tmpPath, DB_PATH);
}

function seedAdminFromEnv() {
  const db = readDb();
  const hasAdmin = db.users.some(u => u.role === 'admin');
  if (!hasAdmin) {
    const email = (process.env.ADMIN_EMAIL || 'admin@globallinkbank.com').trim().toLowerCase();
    const password = process.env.ADMIN_PASSWORD || 'ChangeMeAdmin!2026';
    const pin = process.env.ADMIN_PIN || '0000';

    db.users.push({
      id: 'usr_admin_01',
      name: 'Admin Control Desk',
      email,
      passwordHash: bcrypt.hashSync(password, 10),
      pinHash: bcrypt.hashSync(pin, 10),
      countryCode: 'US',
      accountCode: 'GLB-000001',
      role: 'admin',
      balanceUSD: 0,
      kycStatus: 'VERIFIED',
      kycNote: '',
      kycDocs: null,
      card: {
        status: 'ACTIVE',
        frozen: false,
        balanceUSD: 0,
        pan: '',
        expiry: '',
        cvv: '',
        activatedAt: null,
        transactions: []
      },
      createdAt: new Date().toISOString()
    });
    writeDb(db);
    console.log(`[DB] Initialized Admin account (${email}) from environment.`);
  }
}

function sanitizeUser(u) {
  const { passwordHash, pinHash, ...safe } = u;
  return safe;
}

module.exports = {
  readDb,
  writeDb,
  seedAdminFromEnv,
  sanitizeUser
};
