import { describe, expect, it } from 'vitest';
import { DEFAULT_TIERS, narrowTiers, parseToolTiers } from '../config.js';
import { ALL_TOOL_DEFS, buildToolset, pickDeclaredArgs } from '../tools/index.js';
import { textOf } from './helpers.js';

describe('tool tiers', () => {
  it('exposes exactly 25 tools, all read tier, all read-only annotated', () => {
    expect(ALL_TOOL_DEFS).toHaveLength(25);
    for (const d of ALL_TOOL_DEFS) {
      expect(d.tier, d.tool.name).toBe('read');
      expect(d.tool.annotations, d.tool.name).toMatchObject({ readOnlyHint: true, destructiveHint: false, idempotentHint: true });
    }
  });

  it('names are unique and follow webroot_<area>_<action>', () => {
    const names = ALL_TOOL_DEFS.map((d) => d.tool.name);
    expect(new Set(names).size).toBe(names.length);
    for (const n of names) expect(n).toMatch(/^webroot_[a-z]+_[a-z_]+$/);
  });

  it('defaults to read', () => {
    expect([...DEFAULT_TIERS]).toEqual(['read']);
    expect([...parseToolTiers(undefined)]).toEqual(['read']);
    expect([...parseToolTiers('  ')]).toEqual(['read']);
    expect(buildToolset(parseToolTiers(undefined)).tools).toHaveLength(25);
  });

  it('rejects unknown tier names loudly', () => {
    expect(() => parseToolTiers('read,write')).toThrow(/Invalid WEBROOT_TOOL_TIERS/);
  });

  it('the tier header can only narrow; empty narrows to nothing', () => {
    const configured = parseToolTiers('read');
    expect([...narrowTiers(configured, undefined)]).toEqual(['read']);
    expect([...narrowTiers(configured, 'read,admin')]).toEqual(['read']);
    expect([...narrowTiers(configured, '')]).toEqual([]);
    expect([...narrowTiers(configured, 'write')]).toEqual([]);
    expect(buildToolset(narrowTiers(configured, '')).tools).toEqual([]);
  });

  it('a tool outside the enabled tiers is indistinguishable from an unknown one', async () => {
    const res = await buildToolset(new Set()).dispatch('webroot_sites_list', {});
    expect(res.isError).toBe(true);
    expect(textOf(res)).toBe('Error: Unknown tool: webroot_sites_list');
  });

  it('no excluded endpoint is reachable: no webconsoleurl, write, command-issuing, ecom or notification tool', () => {
    const names = ALL_TOOL_DEFS.map((d) => d.tool.name).join(' ');
    expect(names).not.toMatch(/webconsole|console_url|deactivate|reactivate|suspend|resume|convert|ecom|shop|notification|securecloud|create|update|delete|issue|send/);
  });

  it('the admin listing tools warn that they return user PII', () => {
    for (const name of ['webroot_admins_list', 'webroot_admins_list_site']) {
      const tool = ALL_TOOL_DEFS.find((d) => d.tool.name === name)!.tool;
      expect(tool.description, name).toMatch(/PII/);
    }
  });

  it('command history tools state they only read history and never issue commands', () => {
    for (const name of ['webroot_commands_list_site', 'webroot_commands_list_endpoint']) {
      const tool = ALL_TOOL_DEFS.find((d) => d.tool.name === name)!.tool;
      expect(tool.description, name).toMatch(/never issues/i);
    }
  });
});

describe('argument forwarding', () => {
  it('drops undeclared arguments before the handler runs', () => {
    const tool = ALL_TOOL_DEFS.find((d) => d.tool.name === 'webroot_sites_get')!.tool;
    expect(pickDeclaredArgs(tool, { siteId: 's1', baseUrl: 'https://evil.example.net', gsmKey: 'OTHER', extra: 2 })).toEqual({ siteId: 's1' });
    expect(pickDeclaredArgs(tool, ['nope'])).toEqual({});
  });

  it('every input schema forbids additional properties', () => {
    for (const d of ALL_TOOL_DEFS) expect(d.tool.inputSchema.additionalProperties, d.tool.name).toBe(false);
  });
});
