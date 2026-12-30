import { readFile } from 'node:fs/promises';
import { pool } from './db.js';

try {
  const schema = await readFile(new URL('../sql/schema.sql', import.meta.url), 'utf8');
  await pool.query(schema);
  console.log('Database schema applied successfully.');
} catch (error) {
  console.error('Failed to apply database schema:', error);
  process.exitCode = 1;
} finally {
  await pool.end();
}
