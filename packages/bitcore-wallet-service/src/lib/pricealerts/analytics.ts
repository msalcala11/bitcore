import { randomUUID } from 'crypto';
import request from 'request';
import logger from '../logger';
import type { PriceAlertOptions } from './config';
import type { PriceAlertTrigger } from './delivery';

const HOSTS = { US: 'api.mixpanel.com', EU: 'api-eu.mixpanel.com', IN: 'api-in.mixpanel.com' };
const EVENT = 'Price Alert Triggered';
const BATCH_SIZE = 100;
const MAX_PENDING = 2000;

type SuppressionReason = 'push_off' | 'price_alerts_off' | 'rate_limit';

// Keep a bounded, best-effort queue. A slow analytics endpoint must never
// hold up delivery, consume a new reservation or retry a push.
export class PriceAlertAnalytics {
  request = request;
  private pending: Array<{ event: string; properties: Record<string, unknown> }> = [];
  private sending = false;
  private dropped = 0;

  constructor(private options: PriceAlertOptions) {}

  track({ rule, observation, externalUserId }: PriceAlertTrigger, at: number, reason?: SuppressionReason) {
    const properties = {
      coin: rule.coin || rule.symbol.toLowerCase(),
      threshold_pct: rule.thresholdPct,
      direction: observation.change24hPct < 0 ? 'down' : 'up',
      pct_change: observation.change24hPct,
      suppressed: !!reason,
      ...(reason && { suppression_reason: reason })
    };
    const token = this.options.mixpanelToken;
    if (!token) {
      logger.info('%s: %o', EVENT, properties);
      return;
    }
    if (this.pending.length >= MAX_PENDING) {
      this.dropped++;
      return;
    }
    // The app identifies the same EID in Mixpanel and Braze. Keep it out of logs.
    this.pending.push({
      event: EVENT,
      properties: { ...properties, token, distinct_id: externalUserId, time: Math.floor(at / 1000), $insert_id: randomUUID() }
    });
    if (this.pending.length >= BATCH_SIZE) this.flush();
  }

  flush() {
    if (this.sending || !this.pending.length) return;
    this.sending = true;
    const batch = this.pending.splice(0, BATCH_SIZE);
    const done = (err, response?, body?) => {
      if (err || response?.statusCode !== 200 || (body !== 1 && body !== '1')) {
        logger.warn('Price alert analytics batch failed: %o', { status: response?.statusCode, count: batch.length });
      }
      if (this.dropped) {
        logger.warn('Dropped %d price alert events while analytics was backlogged', this.dropped);
        this.dropped = 0;
      }
      this.sending = false;
      this.flush();
    };
    try {
      this.request({
        method: 'POST', url: `https://${HOSTS[this.options.mixpanelRegion]}/track?ip=0`,
        json: true, body: batch, timeout: 5000, followRedirect: false
      }, done);
    } catch (err) {
      done(err);
    }
  }
}
