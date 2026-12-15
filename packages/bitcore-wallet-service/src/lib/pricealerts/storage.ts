import { createHash } from 'crypto';
import { Lock } from '../lock';
import { priceAlertSetForOwner } from '../model/pricealert';
import { PRICE_ALERT_DEFAULTS } from './config';
import type { PriceAlertObservation, PriceAlertRegistration, PriceAlertRule, ResolvedPriceAlertAsset } from '../model/pricealert';
import type { Storage } from '../storage';
import type { Db, UpdateWriteOpResult } from 'mongodb';

export const PRICE_ALERT_COLLECTIONS = {
  PRICE_ALERT_REGISTRATIONS: 'price_alert_registrations',
  PRICE_ALERT_RULES: 'price_alert_rules',
  PRICE_ALERT_DELIVERIES: 'price_alert_deliveries'
};

export const PRICE_ALERT_COOLDOWN_MS = 24 * 60 * 60 * 1000;

function outsideCooldown(now: number) {
  return { $or: [{ nextEligibleAt: { $exists: false } }, { nextEligibleAt: { $lte: now } }] };
}

// Recheck the same rule and its cooldown at write time for both outcomes.
function eligibleRule(rule: PriceAlertRule, now: number) {
  return {
    _id: rule._id, alertSetId: rule.alertSetId, enabled: true,
    thresholdPct: rule.thresholdPct, code: rule.code, providerId: rule.providerId,
    ...outsideCooldown(now)
  };
}

function checkAcknowledgement(result: UpdateWriteOpResult) {
  if (result?.result?.ok !== 1 || result.result['writeConcernError'] ||
      typeof result.matchedCount !== 'number' || typeof result.modifiedCount !== 'number') {
    throw new Error('Price alert write was not positively acknowledged');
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
      rules.createIndex({ enabled: 1, nextEligibleAt: 1, thresholdPct: 1, providerId: 1, code: 1 }),
      rules.createIndex({ enabled: 1, providerId: 1, code: 1, _id: 1, thresholdPct: 1, nextEligibleAt: 1 }),
      db.collection(PRICE_ALERT_COLLECTIONS.PRICE_ALERT_DELIVERIES).createIndex({ expiresAt: 1 }, { expireAfterSeconds: 0 })
    ]);
  }

  private key(...parts: string[]): string {
    return createHash('sha256').update(JSON.stringify(parts)).digest('hex');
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

  listRules(ownerId: string): Promise<PriceAlertRule[]> {
    return this.rules.find({ alertSetId: priceAlertSetForOwner(ownerId), enabled: true }, { readPreference: 'primary' })
      .sort({ _id: 1 }).toArray();
  }

  getRule(ownerId: string, assetKey: string): Promise<PriceAlertRule> {
    const alertSetId = priceAlertSetForOwner(ownerId);
    return this.rules.findOne({ _id: this.key(alertSetId, assetKey), alertSetId }, { readPreference: 'primary' });
  }

  countEnabledRules(ownerId: string): Promise<number> {
    return this.rules.countDocuments({ alertSetId: priceAlertSetForOwner(ownerId), enabled: true }, { readPreference: 'primary' });
  }

  async saveRule(ownerId: string, asset: ResolvedPriceAlertAsset, thresholdPct: number, code: string) {
    const alertSetId = priceAlertSetForOwner(ownerId);
    // Never replace a document: the cooldown is independent of configuration.
    await this.upsertChanged(this.rules, this.key(alertSetId, asset.assetKey),
      { ...asset, thresholdPct, code, enabled: true }, { alertSetId });
  }

  async disableRule(ownerId: string, assetKey: string) {
    const alertSetId = priceAlertSetForOwner(ownerId);
    await this.rules.updateOne({ _id: this.key(alertSetId, assetKey), alertSetId, enabled: true },
      { $set: { enabled: false, updatedAt: Date.now() } });
  }

  markets(thresholds = PRICE_ALERT_DEFAULTS.thresholds) {
    return this.rules.aggregate<{ providerId: string; code: string; minThresholdPct: number }>([
      { $match: { enabled: true, thresholdPct: { $in: thresholds }, ...outsideCooldown(Date.now()) } },
      { $group: { _id: { providerId: '$providerId', code: '$code' }, minThresholdPct: { $min: '$thresholdPct' } } },
      { $project: { _id: 0, providerId: '$_id.providerId', code: '$_id.code', minThresholdPct: 1 } },
      { $sort: { providerId: 1, code: 1 } }
    ], { readPreference: 'primary' }).toArray();
  }

  candidates(observation: PriceAlertObservation, now: number, after: string | undefined, through: string | undefined,
    limit: number, thresholds = PRICE_ALERT_DEFAULTS.thresholds): Promise<PriceAlertRule[]> {
    const filter: any = {
      enabled: true, providerId: observation.providerId, code: observation.code,
      thresholdPct: { $in: thresholds, $lte: Math.abs(observation.change24hPct) },
      ...outsideCooldown(now)
    };
    if (after || through) filter._id = { ...(after ? { $gt: after } : {}), ...(through ? { $lte: through } : {}) };
    return this.rules.find(filter, { readPreference: 'primary' }).sort({ _id: 1 }).limit(limit).toArray();
  }

  registrationsForRules(rules: PriceAlertRule[]): Promise<PriceAlertRegistration[]> {
    // v1 has one owner per set. Still resolve owner -> set in the common function.
    return this.registrations.find({ _id: { $in: [...new Set(rules.map(rule => rule.alertSetId))] } },
      { readPreference: 'primary' }).toArray();
  }

  async reserve(rule: PriceAlertRule, observation: PriceAlertObservation, now: number): Promise<boolean> {
    const result = await this.rules.updateOne(eligibleRule(rule, now), {
      $set: { nextEligibleAt: now + PRICE_ALERT_COOLDOWN_MS, lastReservedAt: now, lastObservation: observation }
    });
    // No write-concern override. w:0, write concern errors, and ambiguous results
    // must fail closed. The caller stops reservations for the rest of this poll.
    checkAcknowledgement(result);
    if (result.matchedCount === 0 && result.modifiedCount === 0) return false;
    if (result.matchedCount !== 1 || result.modifiedCount !== 1) throw new Error('Uncertain price alert reservation');
    return true;
  }

  // Only the winner of the rule reservation may claim a send. An unexpired
  // destination collides on _id, even across workers, fiat codes and thresholds.
  async reserveDestination(externalUserId: string, brazeDeviceId: string, assetKey: string, now: number): Promise<boolean> {
    const deliveries = this.db.collection<{ _id: string; expiresAt: Date }>(PRICE_ALERT_COLLECTIONS.PRICE_ALERT_DELIVERIES);
    try {
      const result = await deliveries.updateOne({
        _id: this.key(externalUserId, brazeDeviceId, assetKey), expiresAt: { $lte: new Date(now) }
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
      $and: [
        eligibleRule(rule, now),
        { $or: [{ lastSuppressedAt: { $exists: false } }, { lastSuppressedAt: { $lte: cutoff } }] }
      ]
    }, { $set: { lastSuppressedAt: now } });
    checkAcknowledgement(result);
    return result.modifiedCount === 1;
  }
}
