import { expect, test } from "bun:test";
import { RequestTracker } from "./request-tracker";

test("an awaited ID is answered once", () => {
  const tracker = new RequestTracker<{ n: number }>();
  tracker.remember("_a", { n: 1 });
  expect(tracker.awaits("_a")).toBe(true);
  expect(tracker.take("_a")?.info).toEqual({ n: 1 });
  expect(tracker.awaits("_a")).toBe(false);
  expect(tracker.take("_a")).toBeUndefined();
  expect(tracker.take("_never_sent")).toBeUndefined();
});

test("IDs expire after the TTL", () => {
  let now = 0;
  const tracker = new RequestTracker(15 * 60_000, () => now);
  tracker.remember("_a", {});
  now = 15 * 60_000 - 1;
  expect(tracker.awaits("_a")).toBe(true);
  now = 15 * 60_000;
  expect(tracker.awaits("_a")).toBe(false);
  expect(tracker.list()).toEqual([]);
});
