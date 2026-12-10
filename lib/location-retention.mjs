export const LOCATION_EVENT_RETENTION_DAYS = 90;

const DAY_IN_MILLISECONDS = 24 * 60 * 60 * 1000;

export async function pruneExpiredLocationEvents(database, now = Date.now()) {
  const cutoff = now - LOCATION_EVENT_RETENTION_DAYS * DAY_IN_MILLISECONDS;
  const result = await database.prepare(`
    DELETE FROM zone_events
    WHERE institution_id IN (SELECT id FROM institutions)
      AND occurred_at < ?
  `).run(cutoff);
  return { deletedEvents: result.changes, cutoff };
}
