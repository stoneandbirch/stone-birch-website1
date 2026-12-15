// Database access: Neon Postgres in production (DATABASE_URL), PGlite for local testing.
let _q = null, _ready = null;

async function connect() {
  const url = process.env.DATABASE_URL || process.env.POSTGRES_URL || process.env.DATABASE_URL_UNPOOLED;
  if (url) {
    const { neon } = await import('@neondatabase/serverless');
    const sql = neon(url);
    return (text, params = []) => sql.query(text, params);
  }
  if (process.env.SBW_PGLITE) { // local development only
    const { PGlite } = await import(process.env.SBW_PGLITE);
    const db = new PGlite(process.env.SBW_PGLITE_DIR || undefined);
    return async (text, params = []) => (await db.query(text, params)).rows;
  }
  throw Object.assign(new Error('The database is not connected yet. In Vercel, open this project → Storage → Create Database → Neon, then redeploy.'), { status: 503, code: 'no_db' });
}

const SCHEMA = [
  `CREATE TABLE IF NOT EXISTS users (
     id text PRIMARY KEY, email text UNIQUE NOT NULL, name text NOT NULL DEFAULT '', role text NOT NULL DEFAULT 'member',
     active boolean NOT NULL DEFAULT true, pages jsonb, projects jsonb, hide_fields jsonb NOT NULL DEFAULT '[]'::jsonb,
     salt text NOT NULL, hash text NOT NULL, must_change boolean NOT NULL DEFAULT false, failed int NOT NULL DEFAULT 0,
     locked_until timestamptz, last_login timestamptz, created_at timestamptz NOT NULL DEFAULT now())`,
  `CREATE TABLE IF NOT EXISTS sessions (token_hash text PRIMARY KEY, user_id text NOT NULL, expires_at timestamptz NOT NULL, created_at timestamptz NOT NULL DEFAULT now())`,
  `CREATE SEQUENCE IF NOT EXISTS doc_seq`,
  `CREATE TABLE IF NOT EXISTS docs (key text PRIMARY KEY, data jsonb, version int NOT NULL DEFAULT 1, deleted boolean NOT NULL DEFAULT false,
     seq bigint NOT NULL DEFAULT nextval('doc_seq'), updated_at timestamptz NOT NULL DEFAULT now(), updated_by text)`,
  `CREATE INDEX IF NOT EXISTS docs_seq_idx ON docs (seq)`,
  `CREATE TABLE IF NOT EXISTS doc_history (key text NOT NULL, version int NOT NULL, data jsonb, updated_at timestamptz NOT NULL DEFAULT now(), updated_by text, PRIMARY KEY (key, version))`,
  `CREATE TABLE IF NOT EXISTS settings (k text PRIMARY KEY, v jsonb)`,
  `CREATE TABLE IF NOT EXISTS files (id text PRIMARY KEY, name text, type text, size int, parts int NOT NULL DEFAULT 0, complete boolean NOT NULL DEFAULT false, created_by text, created_at timestamptz NOT NULL DEFAULT now())`,
  `CREATE TABLE IF NOT EXISTS file_parts (id text NOT NULL, n int NOT NULL, data text NOT NULL, PRIMARY KEY (id, n))`,
  `CREATE TABLE IF NOT EXISTS portal_links (pid text PRIMARY KEY, token text UNIQUE NOT NULL, active boolean NOT NULL DEFAULT true, pin text NOT NULL DEFAULT '',
     approve boolean NOT NULL DEFAULT true, html text NOT NULL DEFAULT '', snap_at timestamptz, views jsonb NOT NULL DEFAULT '[]'::jsonb,
     fails int NOT NULL DEFAULT 0, locked_until timestamptz, updated_by text, updated_at timestamptz NOT NULL DEFAULT now())`,
  `CREATE TABLE IF NOT EXISTS proposal_pages (slug text PRIMARY KEY, id text NOT NULL, html text NOT NULL DEFAULT '', active boolean NOT NULL DEFAULT true, accepted jsonb, views jsonb NOT NULL DEFAULT '[]'::jsonb, updated_by text, updated_at timestamptz NOT NULL DEFAULT now())`,
  `ALTER TABLE proposal_pages ADD COLUMN IF NOT EXISTS pass_hash text NOT NULL DEFAULT ''`,
  `ALTER TABLE proposal_pages ADD COLUMN IF NOT EXISTS pass_salt text NOT NULL DEFAULT ''`,
  `ALTER TABLE proposal_pages ADD COLUMN IF NOT EXISTS gate jsonb`,
  `ALTER TABLE proposal_pages ADD COLUMN IF NOT EXISTS accepted_hist jsonb NOT NULL DEFAULT '[]'::jsonb`,
  `CREATE TABLE IF NOT EXISTS proposal_tries (k text PRIMARY KEY, fails int NOT NULL DEFAULT 0, locked_until timestamptz, updated_at timestamptz NOT NULL DEFAULT now())`,
  `CREATE TABLE IF NOT EXISTS contract_pages (slug text PRIMARY KEY, id text NOT NULL, html text NOT NULL DEFAULT '', active boolean NOT NULL DEFAULT true, title text NOT NULL DEFAULT '', signers jsonb NOT NULL DEFAULT '[]'::jsonb, sigs jsonb NOT NULL DEFAULT '[]'::jsonb, events jsonb NOT NULL DEFAULT '[]'::jsonb, fingerprint text NOT NULL DEFAULT '', pay jsonb, invoice jsonb, gate jsonb, pass_hash text NOT NULL DEFAULT '', pass_salt text NOT NULL DEFAULT '', completed_at timestamptz, updated_by text, updated_at timestamptz NOT NULL DEFAULT now())`,
  `ALTER TABLE contract_pages ADD COLUMN IF NOT EXISTS pass_code text NOT NULL DEFAULT ''`,
  `CREATE TABLE IF NOT EXISTS invoices (id text PRIMARY KEY, pid text NOT NULL DEFAULT '', num text NOT NULL DEFAULT '', kind text NOT NULL DEFAULT 'custom', title text NOT NULL DEFAULT '', status text NOT NULL DEFAULT 'draft', data jsonb NOT NULL DEFAULT '{}'::jsonb, created_by text, created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now())`,
  `CREATE INDEX IF NOT EXISTS invoices_pid ON invoices (pid)`,
  `ALTER TABLE portal_links ADD COLUMN IF NOT EXISTS show_inv boolean NOT NULL DEFAULT false`,
  `ALTER TABLE portal_links ADD COLUMN IF NOT EXISTS slug text`,
  `CREATE UNIQUE INDEX IF NOT EXISTS portal_links_slug ON portal_links (slug) WHERE slug IS NOT NULL AND slug <> ''`,
  `ALTER TABLE portal_links ADD COLUMN IF NOT EXISTS share boolean NOT NULL DEFAULT false`,
  `CREATE TABLE IF NOT EXISTS client_shares (id text PRIMARY KEY, pid text NOT NULL, kind text NOT NULL, name text, url text, file_id text, type text, size int, title text, img text, site text, comment text NOT NULL DEFAULT '', by_name text, deleted boolean NOT NULL DEFAULT false, created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now())`,
  `CREATE INDEX IF NOT EXISTS client_shares_pid ON client_shares (pid, created_at DESC)`,
  `CREATE TABLE IF NOT EXISTS guide_pages (slug text PRIMARY KEY, title text NOT NULL DEFAULT '', pass_hash text NOT NULL DEFAULT '', pass_salt text NOT NULL DEFAULT '', pass_code text NOT NULL DEFAULT '', active boolean NOT NULL DEFAULT true, views jsonb NOT NULL DEFAULT '[]'::jsonb, sent jsonb NOT NULL DEFAULT '[]'::jsonb, created_by text, created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now())`,
  `CREATE TABLE IF NOT EXISTS questionnaires (id text PRIMARY KEY, pid text NOT NULL DEFAULT '', token text NOT NULL UNIQUE, who text NOT NULL DEFAULT 'primary', name text NOT NULL DEFAULT '', email text NOT NULL DEFAULT '', rooms jsonb NOT NULL DEFAULT '[]'::jsonb, answers jsonb NOT NULL DEFAULT '{}'::jsonb, done jsonb NOT NULL DEFAULT '[]'::jsonb, status text NOT NULL DEFAULT 'sent', events jsonb NOT NULL DEFAULT '[]'::jsonb, reminded jsonb NOT NULL DEFAULT '[]'::jsonb, sent_at timestamptz, opened_at timestamptz, last_at timestamptz, submitted_at timestamptz, created_by text, created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now())`,
  `CREATE INDEX IF NOT EXISTS questionnaires_pid ON questionnaires (pid)`,
  `CREATE TABLE IF NOT EXISTS time_entries (id text PRIMARY KEY, pid text NOT NULL DEFAULT '', uid text NOT NULL DEFAULT '', day text NOT NULL DEFAULT '', mins int NOT NULL DEFAULT 0, data jsonb NOT NULL DEFAULT '{}'::jsonb, created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now())`,
  `CREATE INDEX IF NOT EXISTS time_entries_pid ON time_entries (pid)`,
  `CREATE INDEX IF NOT EXISTS time_entries_day ON time_entries (day)`,
  `CREATE TABLE IF NOT EXISTS time_running (uid text PRIMARY KEY, data jsonb NOT NULL DEFAULT '{}'::jsonb, started_at timestamptz NOT NULL DEFAULT now())`,
  `CREATE TABLE IF NOT EXISTS portal_quotes (pid text NOT NULL, qid text NOT NULL, html text NOT NULL DEFAULT '', updated_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY (pid, qid))`,
  `ALTER TABLE portal_quotes ADD COLUMN IF NOT EXISTS opens int NOT NULL DEFAULT 0`,
  `ALTER TABLE portal_quotes ADD COLUMN IF NOT EXISTS last_open timestamptz`,
  `ALTER TABLE portal_quotes ADD COLUMN IF NOT EXISTS qtok text`,
  `ALTER TABLE portal_quotes ADD COLUMN IF NOT EXISTS needpin boolean NOT NULL DEFAULT false`,
  `CREATE UNIQUE INDEX IF NOT EXISTS portal_quotes_qtok ON portal_quotes (qtok) WHERE qtok IS NOT NULL`
];

export async function q(text, params) {
  if (!_q) _q = await connect();
  if (!_ready) _ready = (async () => { for (const s of SCHEMA) await _q(s); })().catch(e => { _ready = null; throw e; });
  await _ready;
  return _q(text, params);
}
export async function one(text, params) { const r = await q(text, params); return r[0] || null; }
