import { createHash } from 'crypto';
import { Lock } from '../lock';
import { priceAlertSetForOwner, priceAlertToken } from '../model/pricealert';
import type { PriceAlertObservation, PriceAlertRegistration, PriceAlertRule, ResolvedPriceAlertAsset } from '../model/pricealert';
import type { Storage } from '../storage';
import type { Db, UpdateWriteOpResult } from 'mongodb';

export const PRICE_ALERT_COLLECTIONS = {
  PRICE_ALERT_REGISTRATIONS: 'price_alert_registrations',
  PRICE_ALERT_RULES: 'price_alert_rules',
  PRICE_ALERT_DELIVERIES: 'price_alert_deliveries'
};

export const PRICE_ALERT_COOLDOWN_MS = 24 * 60 * 60 * 1000;

// Older rules could store an EVM address without 0x. Preserve their original
// MongoDB IDs and cooldowns while returning a consistent selector to callers.
function canonicalRule(rule: PriceAlertRule): PriceAlertRule {
  if (!rule?.tokenAddress) return rule;
  return { ...rule, ...priceAlertToken(rule.chain, rule.tokenAddress) };
}

function checkAcknowledgement(result: UpdateWriteOpResult) {
  if (result?.result?.ok !== 1 || result.result['writeConcernError'] ||
      typeof result.matchedCount !== 'number' || typeof result.modifiedCount !== 'number') {
    throw new Error('Price alert reservation was not positively acknowledged');
  }
}

export class PriceAlertStorage {
  private readonly db: Db;
  private readonly lock: Lock;

  constructor(storage: Storage) {
    this.db = storage.db;
    this.lock = new Lock(storage);
  }

  // All API processes use the same lock for changes to an alert set's membership.
  withRuleLock<T>(ownerId: string, task: () => Promise<T>): Promise<T> {
    const token = 'price-alerts:' + priceAlertSetForOwner(ownerId);
    return new Promise((resolve, reject) => {
      this.lock.runLocked(token, { waitTime: 5000 },
        (err, result) => err ? reject(err) : resolve(result),
        done => Promise.resolve().then(task).then(result => done(null, result), done));
    });
  }

  private get registrations() {
    return this.db.collection<PriceAlertRegistration>(PRICE_ALERT_COLLECTIONS.PRICE_ALERT_REGISTRATIONS);
  }

  private get rules() {
    return this.db.collection<PriceAlertRule>(PRICE_ALERT_COLLECTIONS.PRICE_ALERT_RULES);
  }

  static async createIndexes(db: Db) {
    const rules = db.collection(PRICE_ALERT_COLLECTIONS.PRICE_ALERT_RULES);
    await Promise.all([
      rules.createIndex({ alertSetId: 1, enabled: 1 }),
      rules.createIndex({ enabled: 1, providerId: 1, code: 1, _id: 1, thresholdPct: 1, nextEligibleAt: 1 }),
      db.collection(PRICE_ALERT_COLLECTIONS.PRICE_ALERT_DELIVERIES).createIndex({ expiresAt: 1 }, { expireAfterSeconds: 0 })
    ]);
  }

  private key(id: string, assetKey: string): string {
    return createHash('sha256').update(JSON.stringify([id, assetKey])).digest('hex');
  }

  private ruleIds(alertSetId: string, assetKey: string) {
    const ids = [this.key(alertSetId, assetKey)];
    const legacy = assetKey.replace(/^(token:[^:]+:)0x([0-9a-f]{40})$/, '$1$2');
    if (legacy !== assetKey) ids.push(this.key(alertSetId, legacy));
    return ids;
  }

  // MongoDB 3.6 does not retry concurrent-upsert duplicate keys. The changed-only
  // predicate also deliberately collides on identical retries; then update without
  // upsert, preserving updatedAt. _id guarantees uniqueness before indexes finish.
  private async upsertChanged(collection, id: string, fields, inserted) {
    const filter = { _id: id, $or: Object.entries(fields).map(([key, value]) => ({ [key]: { $ne: value } })) };
    const update = { $set: { ...fields, updatedAt: Date.now() }, $setOnInsert: { ...inserted, createdAt: Date.now() } };
    try {
      await collection.updateOne(filter, update, { upsert: true });
    } catch (err) {
      if (err.code !== 11000) throw err;
      await collection.updateOne(filter, update);
    }
  }

  getRegistration(ownerId: string): Promise<PriceAlertRegistration> {
    return this.registrations.findOne({ _id: ownerId, alertSetId: priceAlertSetForOwner(ownerId) }, { readPreference: 'primary' });
  }

  async saveRegistration(ownerId: string, fields: Partial<PriceAlertRegistration>) {
    await this.upsertChanged(this.registrations, ownerId, fields, { alertSetId: priceAlertSetForOwner(ownerId) });
  }

  async listRules(ownerId: string): Promise<PriceAlertRule[]> {
    const rules = await this.rules.find({ alertSetId: priceAlertSetForOwner(ownerId), enabled: true }, { readPreference: 'primary' })
      .sort({ _id: 1 }).toArray();
    return rules.map(canonicalRule);
  }

  async getRule(ownerId: string, assetKey: string): Promise<PriceAlertRule> {
    const alertSetId = priceAlertSetForOwner(ownerId);
    const rule = await this.rules.findOne({ _id: { $in: this.ruleIds(alertSetId, assetKey) }, alertSetId },
      { readPreference: 'primary', sort: { enabled: -1, updatedAt: -1 } });
    return canonicalRule(rule);
  }

  countEnabledRules(ownerId: string): Promise<number> {
    return this.rules.countDocuments({ alertSetId: priceAlertSetForOwner(ownerId), enabled: true }, { readPreference: 'primary' });
  }

  async saveRule(ownerId: string, asset: ResolvedPriceAlertAsset, thresholdPct: number, code: string, existingId?: string) {
    const alertSetId = priceAlertSetForOwner(ownerId);
    const ids = this.ruleIds(alertSetId, asset.assetKey);
    const id = ids.includes(existingId) ? existingId : ids[0];
    // Never replace a document: the cooldown is independent of configuration.
    await this.upsertChanged(this.rules, id,
      { ...asset, thresholdPct, code, enabled: true }, { alertSetId });
  }

  async disableRule(ownerId: string, assetKey: string) {
    const alertSetId = priceAlertSetForOwner(ownerId);
    await this.rules.updateMany({ _id: { $in: this.ruleIds(alertSetId, assetKey) }, alertSetId, enabled: true },
      { $set: { enabled: false, updatedAt: Date.now() } });
  }

  markets(): Promise<Array<{ providerId: string; code: string }>> {
    return this.rules.aggregate([
      { $match: { enabled: true } },
      { $group: { _id: { providerId: '$providerId', code: '$code' } } },
      { $replaceRoot: { newRoot: '$_id' } },
      { $sort: { providerId: 1, code: 1 } }
    ], { readPreference: 'primary' }).toArray();
  }

  async candidates(observation: PriceAlertObservation, now: number, after: string | undefined, through: string | undefined, limit: number): Promise<PriceAlertRule[]> {
    const filter: any = {
      enabled: true, providerId: observation.providerId, code: observation.code,
      thresholdPct: { $lte: Math.abs(observation.change24hPct) },
      $or: [{ nextEligibleAt: { $exists: false } }, { nextEligibleAt: { $lte: now } }]
    };
    if (after || through) filter._id = { ...(after ? { $gt: after } : {}), ...(through ? { $lte: through } : {}) };
    const rules = await this.rules.find(filter, { readPreference: 'primary' }).sort({ _id: 1 }).limit(limit).toArray();
    return rules.map(canonicalRule);
  }

  registrationsForRules(rules: PriceAlertRule[]): Promise<PriceAlertRegistration[]> {
    // v1 has one owner per set. Still resolve owner -> set in the common function.
    return this.registrations.find({ _id: { $in: [...new Set(rules.map(rule => rule.alertSetId))] } },
      { readPreference: 'primary' }).toArray();
  }

  async reserve(rule: PriceAlertRule, observation: PriceAlertObservation, now: number): Promise<boolean> {
    const result = await this.rules.updateOne({
      _id: rule._id, alertSetId: rule.alertSetId, enabled: true,
      thresholdPct: rule.thresholdPct, code: rule.code, providerId: rule.providerId,
      $or: [{ nextEligibleAt: { $exists: false } }, { nextEligibleAt: { $lte: now } }]
    }, { $set: { nextEligibleAt: now + PRICE_ALERT_COOLDOWN_MS, lastReservedAt: now, lastObservation: observation } });
    // No write-concern override. w:0, write concern errors, and ambiguous results
    // must fail closed. The caller stops reservations for the rest of this poll.
    checkAcknowledgement(result);
    if (result.matchedCount === 0 && result.modifiedCount === 0) return false;
    if (result.matchedCount !== 1 || result.modifiedCount !== 1) throw new Error('Uncertain price alert reservation');
    return true;
  }

  // Only the winner of the rule reservation may claim a send. An unexpired
  // destination collides on _id, even across workers, fiat codes and thresholds.
  async reserveDestination(externalUserId: string, assetKey: string, now: number): Promise<boolean> {
    const deliveries = this.db.collection<{ _id: string; expiresAt: Date }>(PRICE_ALERT_COLLECTIONS.PRICE_ALERT_DELIVERIES);
    try {
      const result = await deliveries.updateOne({
        _id: this.key(externalUserId, assetKey), expiresAt: { $lte: new Date(now) }
      }, { $set: { expiresAt: new Date(now + PRICE_ALERT_COOLDOWN_MS) } }, { upsert: true });
      checkAcknowledgement(result);
      if (result.upsertedCount === 1 && result.matchedCount === 0 && result.modifiedCount === 0) return true;
      if (result.upsertedCount === 0 && result.matchedCount === 1 && result.modifiedCount === 1) return true;
      throw new Error('Uncertain price alert destination reservation');
    } catch (err) {
      if (err.code === 11000) return false;
      throw err;
    }
  }

  // A paused rule may qualify every minute. Count it once per day across
  // workers without consuming its delivery cooldown when push is re-enabled.
  async markSuppressed(rule: PriceAlertRule, now: number): Promise<boolean> {
    const cutoff = now - PRICE_ALERT_COOLDOWN_MS;
    if (rule.lastSuppressedAt > cutoff) return false;
    const result = await this.rules.updateOne({
      _id: rule._id, enabled: true, code: rule.code, thresholdPct: rule.thresholdPct,
      $or: [{ lastSuppressedAt: { $exists: false } }, { lastSuppressedAt: { $lte: cutoff } }]
    }, { $set: { lastSuppressedAt: now } });
    return result.modifiedCount === 1;
  }
}
