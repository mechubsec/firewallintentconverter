import { describe, it, expect } from 'vitest';
import { parseSrxConfig } from '../src/parsers/srx-parser.js';
import { convertToSrxSetCommands } from '../src/converters/srx-converter.js';
import { buildSrxXml } from '../src/converters/srx-xml-builder.js';

const source = () => parseSrxConfig([
  'set class-of-service schedulers data transmit-rate percent 40',
  'set class-of-service schedulers data buffer-size percent 30',
].join('\n')).intermediateConfig;

describe('SRX CoS percentages', () => {
  it('keeps the number in set output', () => {
    const output = convertToSrxSetCommands(source()).commands;
    expect(output).toContain('set class-of-service schedulers data transmit-rate percent 40');
    expect(output).toContain('set class-of-service schedulers data buffer-size percent 30');
  });

  it('nests the percent element in XML', () => {
    const { xml } = buildSrxXml(source());
    expect(xml).toContain('<buffer-size><percent>30</percent></buffer-size>');
  });
});
