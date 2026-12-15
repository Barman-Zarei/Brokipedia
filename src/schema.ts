import { SCHEMA } from './schema.generated';
const ready = new WeakSet<object>();
/** Creates all tables on first use. Statements are IF NOT EXISTS, so concurrent first requests and re-runs are harmless. */
export async function ensureSchema(db: D1Database) {
  if (ready.has(db)) return;
  const has = await db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name='users'").first();
  if (!has) {
    try { await db.batch(SCHEMA.map((s) => db.prepare(s))); }
    catch (e) { // another request may have created the schema at the same time
      const again = await db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name='users'").first();
      if (!again) throw e;
    }
  }
  ready.add(db);
}
