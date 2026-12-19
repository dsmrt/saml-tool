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

/** Where an ID stands, so a refusal can say why. */
export type RequestState =
  | { readonly state: "awaiting"; readonly issuedAt: number }
  | { readonly state: "answered"; readonly answeredAt: number }
  | { readonly state: "unknown" };

export class RequestTracker<Info = Record<string, unknown>> {
  private readonly pending = new Map<string, Pending<Info>>();
  /** IDs answered within the TTL, so a replay is told apart from an ID never sent. */
  private readonly answered = new Map<string, number>();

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
    if (entry) this.answered.set(id, this.clock());
    return entry;
  }

  /** Whether `id` is awaited, was answered (within the TTL), or is unknown (never sent, or expired). */
  status(id: string): RequestState {
    this.sweep();
    const pending = this.pending.get(id);
    if (pending) return { state: "awaiting", issuedAt: pending.issuedAt };
    const answeredAt = this.answered.get(id);
    return answeredAt === undefined ? { state: "unknown" } : { state: "answered", answeredAt };
  }

  list(): Pending<Info>[] {
    this.sweep();
    return [...this.pending.values()];
  }

  private sweep(): void {
    const cutoff = this.clock() - this.ttlMs;
    for (const [id, entry] of this.pending) if (entry.issuedAt <= cutoff) this.pending.delete(id);
    for (const [id, at] of this.answered) if (at <= cutoff) this.answered.delete(id);
  }
}
