import { VerifiedHeaderStore } from '../runtime/header_store.mjs';

/**
 * In-memory Bend-verified header store (browser and Node safe).
 */
export class MemoryHeaderStore extends VerifiedHeaderStore {
  constructor(options = {}) {
    let snapshot = null;
    super({
      checkpoint: options.checkpoint,
      backend: {
        load: () => (snapshot ? structuredClone(snapshot) : null),
        save: (next) => { snapshot = structuredClone(next); },
      },
    });
  }
}
