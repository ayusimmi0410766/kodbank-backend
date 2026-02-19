import 'dotenv/config';
import express from 'express';
import cors from 'cors';
import cookieParser from 'cookie-parser';
import jwt from 'jsonwebtoken';
import bcrypt from 'bcryptjs';
import db, { connectDB, initDB } from './db.js';

if (!process.env.JWT_SECRET) {
  throw new Error('JWT_SECRET environment variable is required');
}

const app = express();
const PORT = process.env.PORT || 5000;
const JWT_SECRET = process.env.JWT_SECRET;
const JWT_EXPIRY = process.env.JWT_EXPIRY || '1h';
const COOKIE_MAX_AGE = 60 * 60 * 1000;

app.use(cors({
  origin: process.env.FRONTEND_URL,
  credentials: true
}));
app.use(cookieParser());
app.use(express.json());

app.get('/', (req, res) => {
  res.send('Kodbank Backend Running 🚀');
});

app.post('/api/register', async (req, res) => {
  try {
    const { uid, username, email, password, phone } = req.body;
    if (!uid || !username || !password || !email || !phone) {
      return res.status(400).json({ error: 'All fields are required: uid, username, email, password, phone' });
    }
    const hashedPassword = bcrypt.hashSync(password, 10);
    await db.query(
      'INSERT INTO "KodUser" (uid, username, email, password, phone, role, balance) VALUES ($1, $2, $3, $4, $5, $6, $7)',
      [uid, username, email, hashedPassword, phone, 'customer', 100000]
    );
    res.status(201).json({ message: 'Registration successful', redirect: '/login' });
  } catch (err) {
    if (err.code === '23505') {
      return res.status(400).json({ error: 'Username or UID already exists' });
    }
    res.status(500).json({ error: 'Registration failed. Please try again.' });
  }
});

app.post('/api/login', async (req, res) => {
  try {
    const username = req.body.username ?? req.body.uname;
    const { password } = req.body;
    if (!username || !password) {
      return res.status(400).json({ error: 'Username and password are required' });
    }
    const result = await db.query(
      'SELECT uid, username, password, role FROM "KodUser" WHERE username = $1',
      [username]
    );
    const user = result.rows[0];
    if (!user) {
      return res.status(401).json({ error: 'Invalid username or password' });
    }
    const validPassword = bcrypt.compareSync(password, user.password);
    if (!validPassword) {
      return res.status(401).json({ error: 'Invalid username or password' });
    }
    const token = jwt.sign(
      { sub: user.username, role: user.role },
      JWT_SECRET,
      { algorithm: 'HS256', expiresIn: JWT_EXPIRY }
    );
    const expiry = new Date(Date.now() + COOKIE_MAX_AGE);
    await db.query('INSERT INTO "UserToken" (token, uid, expiry) VALUES ($1, $2, $3)', [
      token,
      user.uid,
      expiry,
    ]);
    res.cookie('kodbank_token', token, {
      httpOnly: true,
      secure: process.env.NODE_ENV === 'production',
      sameSite: process.env.NODE_ENV === 'production' ? 'none' : 'lax',
      maxAge: COOKIE_MAX_AGE,
      path: '/',
    });
    res.json({ message: 'Login successful', redirect: '/dashboard' });
  } catch (err) {
    res.status(500).json({ error: 'Login failed. Please try again.' });
  }
});

app.get('/api/balance', async (req, res) => {
  try {
    const token = req.cookies.kodbank_token || req.headers.authorization?.replace('Bearer ', '');
    if (!token) {
      return res.status(401).json({ error: 'Authentication required' });
    }
    let decoded;
    try {
      decoded = jwt.verify(token, JWT_SECRET, { algorithms: ['HS256'] });
    } catch (jwtErr) {
      if (jwtErr.name === 'TokenExpiredError') {
        return res.status(401).json({ error: 'Token expired. Please login again.' });
      }
      if (jwtErr.name === 'JsonWebTokenError') {
        return res.status(401).json({ error: 'Invalid token' });
      }
      throw jwtErr;
    }
    const username = decoded.sub;
    if (!username) {
      return res.status(401).json({ error: 'Invalid token payload' });
    }
    const result = await db.query('SELECT balance FROM "KodUser" WHERE username = $1', [username]);
    const user = result.rows[0];
    if (!user) {
      return res.status(404).json({ error: 'User not found' });
    }
    res.json({ balance: user.balance });
  } catch (err) {
    res.status(500).json({ error: 'Failed to fetch balance. Please try again.' });
  }
});

connectDB()
  .then(() => initDB())
  .then(() => {
    app.listen(PORT, () => {});
  })
  .catch((err) => {
    console.error('Database connection failed:', err.message);
    process.exit(1);
  });
