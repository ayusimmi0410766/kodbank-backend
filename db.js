import pg from 'pg';

const { Pool } = pg;

const pool = new Pool({
  host: process.env.DB_HOST,
  port: process.env.DB_PORT,
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
  database: process.env.DB_NAME,
  ssl: { rejectUnauthorized: false },
});

export async function connectDB() {
  const client = await pool.connect();
  try {
    await client.query('SELECT 1');
  } finally {
    client.release();
  }
}

export async function initDB() {
  const client = await pool.connect();
  try {
    await client.query(`
      CREATE TABLE IF NOT EXISTS "KodUser" (
        uid VARCHAR(50) PRIMARY KEY,
        username VARCHAR(100) UNIQUE NOT NULL,
        email VARCHAR(255) NOT NULL,
        password VARCHAR(255) NOT NULL,
        balance DECIMAL(15, 2) NOT NULL DEFAULT 100000,
        phone VARCHAR(20) NOT NULL,
        role VARCHAR(20) NOT NULL DEFAULT 'customer'
      )
    `);
    await client.query(`
      CREATE TABLE IF NOT EXISTS "UserToken" (
        tid SERIAL PRIMARY KEY,
        token VARCHAR(500) UNIQUE NOT NULL,
        uid VARCHAR(50) NOT NULL,
        expiry TIMESTAMP NOT NULL,
        FOREIGN KEY (uid) REFERENCES "KodUser"(uid) ON DELETE CASCADE
      )
    `);
  } finally {
    client.release();
  }
}

export default pool;
