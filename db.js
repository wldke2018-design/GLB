const { Pool } = require('pg');
const bcrypt = require('bcryptjs');

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false }
});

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

let initPromise = null;

async function ensureDb() {
  if (!initPromise) {
    initPromise = (async () => {
      await pool.query(`
        CREATE TABLE IF NOT EXISTS glb_store (
          id TEXT PRIMARY KEY,
          data JSONB NOT NULL,
          updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )
      `);
      const res = await pool.query('SELECT data FROM glb_store WHERE id = $1', ['main']);
      if (res.rows.length === 0) {
        await pool.query(
          'INSERT INTO glb_store (id, data) VALUES ($1, $2::jsonb)',
          ['main', JSON.stringify(INITIAL_DB)]
        );
      }
    })();
  }
  return initPromise;
}

async function readDb() {
  await ensureDb();
  const res = await pool.query('SELECT data FROM glb_store WHERE id = $1', ['main']);
  return res.rows[0].data;
}

async function writeDb(data) {
  await ensureDb();
  await pool.query(
    'UPDATE glb_store SET data = $1::jsonb, updated_at = NOW() WHERE id = $2',
    [JSON.stringify(data), 'main']
  );
}

let seedPromise = null;
async function seedAdminFromEnv() {
  if (!seedPromise) {
    seedPromise = (async () => {
      const db = await readDb();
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
        await writeDb(db);
        console.log(`[DB] Initialized Admin account (${email}) in Neon PostgreSQL.`);
      }
    })();
  }
  return seedPromise;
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
