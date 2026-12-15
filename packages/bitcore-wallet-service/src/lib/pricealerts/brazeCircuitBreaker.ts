import logger from '../logger';
import { MAX_TIMER_MS } from './config';
import type { PriceAlertOptions } from './config';
import type { BrazePushOutcome } from './delivery';

function milliseconds(seconds: unknown): number {
  const ms = Number(seconds) * 1000;
  return Number.isSafeInteger(ms) && ms > 0 ? ms : 0;
}

function retryDelay({ status, headers = {} }: BrazePushOutcome, now: number): number {
  const retry = headers['retry-after'];
  const standard = typeof retry === 'string' && /^[a-z]/i.test(retry)
    ? Date.parse(retry) - now : milliseconds(retry);
  // Braze's reset is an absolute Unix timestamp, and is present even on healthy requests.
  const rateLimit = status === 429
    ? milliseconds(headers['x-ratelimit-retry-after']) || milliseconds(headers['x-ratelimit-reset']) - now
    : 0;
  return Math.max(0, standard || 0, rateLimit);
}

// One per worker, across polls. A poll always drains before the next one can probe.
export class BrazeCircuitBreaker {
  private failures = 0;
  private resumeAt = 0;
  private state: 'ready' | 'paused' | 'probing' = 'ready';

  constructor(private options: PriceAlertOptions) {}

  get paused() { return this.state === 'paused'; }
  get needsProbe() { return this.state === 'probing'; }
  get delayMs() { return this.paused ? Math.min(MAX_TIMER_MS, Math.max(0, this.resumeAt - Date.now())) : 0; }

  beginPoll(): boolean {
    if (this.delayMs > 0) return false;
    if (this.paused) this.state = 'probing';
    return true;
  }

  record(outcome: BrazePushOutcome) {
    const { accepted, status, networkError } = outcome;
    const now = Date.now();
    const immediate = status === 401 || status === 403 || status === 429;
    const transient = networkError || status === 408 || (status >= 500 && status < 600);
    const failed = immediate || transient || (this.needsProbe && !accepted);
    // Keep the longest deadline in the streak. In-flight responses may extend a pause, never end it.
    if (failed) this.resumeAt = Math.max(this.resumeAt, now + retryDelay(outcome, now));
    if (this.paused) return;

    if (!failed) {
      if (this.needsProbe) logger.info('Braze price alert delivery resumed');
      this.state = 'ready';
      this.failures = 0;
      this.resumeAt = 0;
      return;
    }
    this.failures++;
    if (!this.needsProbe && !immediate && this.failures < this.options.brazeFailureThreshold) return;
    this.state = 'paused';
    this.resumeAt = Math.max(this.resumeAt, now + this.options.brazeRecoveryDelayMs);
    logger.warn('Braze price alert reservations paused: %o', { status, networkError, resumeAt: this.resumeAt });
  }
}
