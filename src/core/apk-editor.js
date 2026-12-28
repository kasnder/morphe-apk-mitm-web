import { readZip, extractEntry, writeZip } from './zip-editor.js';

/** A browser-side APK workspace. Patches modify entries without owning ZIP layout or signing. */
export class ApkEditor {
  constructor(input) {
    this.entries = readZip(input);
    this.original = new Map(this.entries.map((entry) => [entry.name, entry]));
    this.replacements = new Map();
  }

  names() {
    return [...new Set([...this.original.keys(), ...this.replacements.keys()])];
  }

  has(name) {
    return this.original.has(name) || this.replacements.has(name);
  }

  read(name) {
    if (this.replacements.has(name)) return this.replacements.get(name).slice();
    const entry = this.original.get(name);
    return entry ? extractEntry(entry) : null;
  }

  replace(name, bytes) {
    if (!name || !(bytes instanceof Uint8Array))
      throw new Error('APK replacements must contain bytes and a path.');
    this.replacements.set(name, bytes.slice());
  }

  build() {
    return writeZip(this.entries, this.replacements);
  }
}
