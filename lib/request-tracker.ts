/**
 * The IDs of requests an SP sent and still awaits an answer to. Each is
 * answered once: taking it removes it, so a replay finds it gone. IDs expire
 * after `ttlMs`, as a real SP forgets abandoned sign-ons.
 */
export interface Pending<Info> {
  readonly id: string;
  readonly issuedAt: number;
  readonly info: Info;
}

export const DEFAULT_REQUEST_TTL_MS = 15 * 60_000;

export class RequestTracker<Info = Record<string, unknown>> {
  private readonly pending = new Map<string, Pending<Info>>();

  constructor(
    private readonly ttlMs = DEFAULT_REQUEST_TTL_MS,
    private readonly clock: () => number = Date.now,
  ) {}

  remember(id: string, info: Info): void {
    this.sweep();
    this.pending.set(id, { id, issuedAt: this.clock(), info });
  }

  /** Whether `id` is awaited (sent, not yet answered, not expired). */
  awaits(id: string): boolean {
    this.sweep();
    return this.pending.has(id);
  }

  /** Answers `id`: returns what was remembered and forgets it, or undefined if it isn't awaited. */
  take(id: string): Pending<Info> | undefined {
    this.sweep();
    const entry = this.pending.get(id);
    this.pending.delete(id);
    return entry;
  }

  list(): Pending<Info>[] {
    this.sweep();
    return [...this.pending.values()];
  }

  private sweep(): void {
    const cutoff = this.clock() - this.ttlMs;
    for (const [id, entry] of this.pending) if (entry.issuedAt <= cutoff) this.pending.delete(id);
  }
}
