/**
 * Sites FadeLink Verify knows from the start (v5.28). Empty in a release build:
 * a person enrols a site on the options page, with the built-in log and witness
 * keys (packages/core/src/waict/trusted.ts) or keys their company gave them. A
 * test build presets its own (build.mjs --preset), so the end-to-end suite needs
 * no clicking.
 */
import type { SiteProfile } from './background';

declare const __FL_PRESET_SITES__: string | undefined;

export const DEFAULT_SITES: SiteProfile[] = typeof __FL_PRESET_SITES__ === 'string' ? (JSON.parse(__FL_PRESET_SITES__) as SiteProfile[]) : [];
