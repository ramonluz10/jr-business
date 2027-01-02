import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { canAssignUserRole, passwordValid } from '../src/settings.js';

test('password complexity requires uppercase, lowercase, number and symbol', () => {
  assert.equal(passwordValid('Senha!12345'), true);
  assert.equal(passwordValid('senha!12345'), false);
  assert.equal(passwordValid('SENHA!12345'), false);
  assert.equal(passwordValid('Senha12345'), false);
  assert.equal(passwordValid('S!a1'), false);
});

test('only owners can assign or modify privileged roles', () => {
  assert.equal(canAssignUserRole('owner','administrator'), true);
  assert.equal(canAssignUserRole('owner','manager'), true);
  assert.equal(canAssignUserRole('administrator','manager'), true);
  assert.equal(canAssignUserRole('administrator','admin'), false);
  assert.equal(canAssignUserRole('administrator','administrator'), false);
  assert.equal(canAssignUserRole('administrator','seller','owner'), false);
  assert.equal(canAssignUserRole('owner','owner'), false);
  assert.equal(canAssignUserRole('administrator','custom-role'), false);
});

test('schema includes isolated tenant tables and permission tables', async () => {
  const schema=await readFile(new URL('../sql/schema.sql',import.meta.url),'utf8');
  assert.match(schema,/CREATE TABLE IF NOT EXISTS role_permissions/);
  assert.match(schema,/CREATE TABLE IF NOT EXISTS user_permissions/);
  assert.match(schema,/CREATE TABLE IF NOT EXISTS audit_logs/);
  assert.match(schema,/CREATE TABLE IF NOT EXISTS branches/);
  assert.match(schema,/CREATE TABLE IF NOT EXISTS backups/);
  assert.match(schema,/CREATE TABLE IF NOT EXISTS platform_admins/);
  assert.match(schema,/company_id UUID NOT NULL/);
});
