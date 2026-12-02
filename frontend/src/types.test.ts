import { describe, expect, it } from 'vitest';
import { hashOf, nameOf, num } from './types';

describe('report helpers', () => {
  it('prefers canonical filename and hash fields', () => {
    expect(nameOf({ id: '1', filename: 'sample.bin', file_name: 'legacy.bin' })).toBe('sample.bin');
    expect(hashOf({ id: '1', sha256: 'abc', hash: 'legacy' })).toBe('abc');
  });

  it('supports legacy report field names and safe fallbacks', () => {
    expect(nameOf({ id: '1', file_name: 'legacy.bin' })).toBe('legacy.bin');
    expect(hashOf({ id: '1', hash: 'legacy' })).toBe('legacy');
    expect(nameOf({ id: '1' })).toBe('Unnamed sample');
    expect(hashOf({ id: '1' })).toBe('—');
  });

  it('accepts only numeric entropy values', () => {
    expect(num(7.25)).toBe(7.25);
    expect(num('7.25')).toBeNull();
    expect(num([7.25])).toBeNull();
  });
});
