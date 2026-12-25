import { describe, it, expect } from 'vitest';
import { validateJunosInput } from '../src/security/junos-input-validation.js';
import { convertToSrxSetCommands } from '../src/converters/srx-converter.js';
import { buildSrxXml } from '../src/converters/srx-xml-builder.js';

const config = (start, end) => ({
  metadata: {}, zones: [], security_policies: [],
  schedules: [{ name: 'office', type: 'recurring', days: ['monday'], start, end }],
});

describe('recurring schedule times', () => {
  it.each([['08:00', '18:00'], ['08:00:00', '18:30:59']])('emits %s to %s in both outputs', (start, end) => {
    expect(convertToSrxSetCommands(config(start, end)).commands)
      .toContain(`set schedulers scheduler office monday start-time ${start} stop-time ${end}`);
    const { xml } = buildSrxXml(config(start, end));
    expect(xml).toContain(`<start-time>${start}</start-time>`);
    expect(xml).toContain(`<stop-time>${end}</stop-time>`);
  });

  it.each(['24:00', '08:60', '08:00:60', '08:00:00:00', '08:00:', '8:00', '08:00 daily', '08:00;x'])('refuses %j', (start) => {
    expect(() => validateJunosInput(config(start, '18:00'))).toThrow(/schedules\[0\]\.start/);
  });
});
