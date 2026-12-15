import request from 'request';
import logger from '../logger';
import { normalizeBrazeDeviceId } from '../model/pricealert';
import type { PriceAlertBrazeTarget, PriceAlertOptions } from './config';
import type { PriceAlertObservation, PriceAlertRule } from '../model/pricealert';
import type { IncomingHttpHeaders } from 'http';

export interface PriceAlertTrigger {
  rule: PriceAlertRule;
  observation: PriceAlertObservation;
  externalUserId: string;
  brazeDeviceId: string;
}

export function priceAlertMessage({ rule, observation, brazeDeviceId }: PriceAlertTrigger, sentAt: number) {
  const deviceId = normalizeBrazeDeviceId(brazeDeviceId);
  if (!deviceId) return;
  // Braze evaluates the body for each eligible device, including devices with no known ID.
  const guard = '{% assign price_alert_device = {{targeted_device.${id}}} | downcase %}' +
    `{% if price_alert_device != '${deviceId}' %}{% abort_message('Price alert device mismatch') %}{% endif %}`;
  // Provider metadata is text. Never allow it to introduce additional Liquid tags.
  const name = rule.name.replace(/{(?=[{%])/g, '');
  const symbol = rule.symbol.replace(/{(?=[{%])/g, '');
  const title = `Price Alert: ${name}`;
  const body = `${guard}${name} has moved ${rule.thresholdPct}%. View the latest price.`;
  const routing = {
    currencyAbbreviation: rule.coin || symbol.toLowerCase(),
    ...(rule.chain ? { chain: rule.chain, tokenAddress: rule.tokenAddress } : {})
  };
  const extra = {
    notification_type: 'price_alert', assetKey: rule.assetKey, ...routing,
    name, symbol, thresholdPct: rule.thresholdPct,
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

export interface BrazePushOutcome {
  accepted: boolean;
  status?: number;
  networkError: boolean;
  headers?: IncomingHttpHeaders;
}

type OnAccepted = (batch: PriceAlertTrigger[], sentAt: number) => void;
type OnOutcome = (outcome: BrazePushOutcome) => void;

// One sequential producer per poll. Count recipients for backpressure and requests for concurrency.
export class PriceAlertDeliveryPool {
  private readonly pending = new Map<string, PriceAlertTrigger[]>();
  private outstanding = 0;
  private activeRequests = 0;
  private wake?: () => void;

  constructor(private options: PriceAlertOptions, private deliver: (batch: PriceAlertTrigger[]) => Promise<void>) {}

  private async waitBelow(limit: number) {
    while (this.outstanding >= limit) await new Promise<void>(resolve => { this.wake = resolve; });
  }

  async waitForCapacity() {
    await this.waitBelow(this.options.maxOutstandingDeliveries);
    return this.options.maxOutstandingDeliveries - this.outstanding;
  }

  drain() {
    return this.waitBelow(1);
  }

  enqueue(reservations: PriceAlertTrigger[]) {
    if (this.outstanding + reservations.length > this.options.maxOutstandingDeliveries) {
      throw new Error('Price alert delivery capacity exceeded');
    }
    for (const item of reservations) {
      // Only identical guards may share a request. Never combine device IDs into an allowlist.
      const message = priceAlertMessage(item, 0);
      if (!message) continue;
      const key = JSON.stringify(message);
      const group = this.pending.get(key) || [];
      group.push(item);
      this.pending.set(key, group);
      this.outstanding++;
    }
    this.pump();
  }

  private pump() {
    while (this.activeRequests < this.options.brazeConcurrency && this.pending.size) {
      const [key, group] = this.pending.entries().next().value;
      const batch = group.splice(0, 50);
      if (!group.length) this.pending.delete(key);
      this.activeRequests++;
      void this.run(batch);
    }
  }

  private async run(batch: PriceAlertTrigger[]) {
    try {
      await this.deliver(batch);
    } catch {
      logger.error('Price alert delivery failed after reservation');
    } finally {
      this.outstanding -= batch.length;
      this.activeRequests--;
      this.wake?.();
      this.wake = undefined;
      this.pump();
    }
  }
}

export class PriceAlertDelivery {
  request = request;

  constructor(private options: PriceAlertOptions, private braze: PriceAlertBrazeTarget) {}

  createPool(onAccepted?: OnAccepted, onOutcome?: OnOutcome) {
    return new PriceAlertDeliveryPool(this.options, async batch => {
      const sentAt = Date.now();
      if (await this.sendBatch(batch, sentAt, onOutcome)) onAccepted?.(batch, sentAt);
    });
  }

  async send(reservations: PriceAlertTrigger[], onAccepted?: OnAccepted) {
    const pool = this.createPool(onAccepted);
    let index = 0;
    while (index < reservations.length) {
      const available = await pool.waitForCapacity();
      pool.enqueue(reservations.slice(index, index + available));
      index += available;
    }
    await pool.drain();
  }

  private sendBatch(batch: PriceAlertTrigger[], sentAt: number, onOutcome?: OnOutcome): Promise<boolean> {
    const messages: any = priceAlertMessage(batch[0], sentAt);
    if (!messages) return Promise.resolve(false);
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
        onOutcome?.({ accepted, status, networkError: !!err, headers: response?.headers });
        logger.info('Price alert Braze outcome: %o', {
          outcome: err ? 'unknown' : accepted ? 'accepted' : 'rejected',
          status, recipients: batch.length, dispatchId: data?.dispatch_id,
          errorCount: Array.isArray(data?.errors) ? data.errors.length : 0,
          // Provider diagnostics can echo the Liquid template, including its device ID.
          error: err?.code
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
