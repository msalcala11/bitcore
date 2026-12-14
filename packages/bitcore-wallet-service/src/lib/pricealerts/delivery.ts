import request from 'request';
import logger from '../logger';
import type { PriceAlertBrazeTarget, PriceAlertOptions } from './config';
import type { PriceAlertObservation, PriceAlertRule } from '../model/pricealert';

export interface PriceAlertTrigger {
  rule: PriceAlertRule;
  observation: PriceAlertObservation;
  externalUserId: string;
}

export function priceAlertMessage(rule: PriceAlertRule, observation: PriceAlertObservation, sentAt: number) {
  const title = `Price Alert: ${rule.name}`;
  const body = `${rule.name} has moved ${rule.thresholdPct}%. View the latest price.`;
  const routing = {
    currencyAbbreviation: rule.coin || rule.symbol.toLowerCase(),
    ...(rule.chain ? { chain: rule.chain, tokenAddress: rule.tokenAddress } : {})
  };
  const extra = {
    notification_type: 'price_alert', assetKey: rule.assetKey, ...routing,
    name: rule.name, symbol: rule.symbol, thresholdPct: rule.thresholdPct,
    change24hPct: observation.change24hPct, direction: observation.change24hPct < 0 ? 'down' : 'up',
    code: rule.code, price: observation.price, observedAt: observation.observedAt,
    sentAt, observationId: observation.id
  };
  // The app's link handler receives the URI independently of Braze's extra object.
  const query = new URLSearchParams({
    ...routing, notification_type: extra.notification_type, code: rule.code,
    thresholdPct: String(extra.thresholdPct), direction: extra.direction, sentAt: String(extra.sentAt)
  });
  const custom_uri = `bitpay://exchange-rate?${query.toString()}`;
  return {
    apple_push: { alert: { title, body }, extra, custom_uri },
    android_push: { alert: body, title, extra, custom_uri }
  };
}

export class PriceAlertDelivery {
  request = request;

  constructor(private options: PriceAlertOptions, private braze: PriceAlertBrazeTarget) {}

  async send(reservations: PriceAlertTrigger[], onAccepted?: (batch: PriceAlertTrigger[], sentAt: number) => void) {
    const groups = new Map<string, PriceAlertTrigger[]>();
    for (const item of reservations) {
      const key = JSON.stringify(priceAlertMessage(item.rule, item.observation, 0));
      const group = groups.get(key) || [];
      group.push(item);
      groups.set(key, group);
    }
    const batches: PriceAlertTrigger[][] = [];
    for (const group of groups.values()) {
      for (let i = 0; i < group.length; i += 50) batches.push(group.slice(i, i + 50));
    }
    let next = 0;
    await Promise.all(Array.from({ length: Math.min(this.options.brazeConcurrency, batches.length) }, async () => {
      while (next < batches.length) {
        const batch = batches[next++];
        const sentAt = Date.now();
        if (await this.sendBatch(batch, sentAt)) onAccepted?.(batch, sentAt);
      }
    }));
  }

  private sendBatch(batch: PriceAlertTrigger[], sentAt: number): Promise<boolean> {
    const messages: any = priceAlertMessage(batch[0].rule, batch[0].observation, sentAt);
    if (this.options.appleMessageVariationId) messages.apple_push.message_variation_id = this.options.appleMessageVariationId;
    if (this.options.androidMessageVariationId) messages.android_push.message_variation_id = this.options.androidMessageVariationId;
    const body = {
      external_user_ids: batch.map(item => item.externalUserId), messages,
      ...(this.options.campaignId ? { campaign_id: this.options.campaignId } : {})
    };
    return new Promise(resolve => {
      const done = (err, response?, responseBody?) => {
        const data = responseBody ?? response?.body;
        const status = response?.statusCode;
        const accepted = !err && status >= 200 && status < 300 && data?.message === 'success';
        logger.info('Price alert Braze outcome: %o', {
          outcome: err ? 'unknown' : accepted ? 'accepted' : 'rejected',
          status, recipients: batch.length, dispatchId: data?.dispatch_id,
          errorCount: Array.isArray(data?.errors) ? data.errors.length : 0,
          error: err?.code, message: data?.message
        });
        resolve(accepted);
      };
      try {
        this.request({
          url: this.braze.messagesSendUrl,
          method: 'POST', json: true, timeout: this.options.brazeTimeoutMs,
          // Prevent redirect handling from issuing another delivery request.
          followRedirect: false,
          headers: { 'Content-Type': 'application/json', Authorization: this.braze.authorization },
          body
        }, done);
      } catch (err) {
        done(err);
      }
    });
  }
}
