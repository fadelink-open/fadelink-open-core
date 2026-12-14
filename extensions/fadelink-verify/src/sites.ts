/**
 * Sites FadeLink Verify knows from the start. Empty in a release build:
 * a person enrols a site on the options page, with the log and witness keys the
 * site's operator publishes (none are built in: packages/core/src/waict/trusted.ts). A
 * test build presets its own (build.mjs --preset), so the end-to-end suite needs
 * no clicking.
 */
import type { SiteProfile } from './engine';

declare const __FL_PRESET_SITES__: string | undefined;

export const DEFAULT_SITES: SiteProfile[] = typeof __FL_PRESET_SITES__ === 'string' ? (JSON.parse(__FL_PRESET_SITES__) as SiteProfile[]) : [];

/** The extension's storage, as both browsers give it. */
export interface Store {
  get(keys: string): Promise<Record<string, unknown>>;
  set(items: Record<string, unknown>): Promise<void>;
  remove(key: string): Promise<void>;
}

/**
 * Set the stored sites aside (engine `setAside`): copied to a key of their own first, then
 * removed, so a failure part-way keeps them. Returns that key.
 */
export async function setAside(store: Store): Promise<string> {
  const key = `sites-set-aside-${new Date().toISOString()}`;
  const { sites } = await store.get('sites');
  await store.set({ [key]: sites });
  await store.remove('sites');
  return key;
}
