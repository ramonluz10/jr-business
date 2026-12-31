import pg from 'pg';
import dotenv from 'dotenv';
dotenv.config();
const { Pool } = pg;
// Render's internal PostgreSQL endpoint uses self-signed TLS certificates.
const ssl = process.env.NODE_ENV === 'production'
  ? { rejectUnauthorized: process.env.RENDER !== 'true' }
  : false;

export const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl
});
pool.on('error', err => console.error('PostgreSQL pool error:', err));
