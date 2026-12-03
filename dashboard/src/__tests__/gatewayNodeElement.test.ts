// © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
// SPDX-License-Identifier: Apache-2.0

import { describe, it, expect, vi } from 'vitest';
import { createGatewayNodeElement } from '@/lib/gatewayNodeElement';

describe('createGatewayNodeElement (H-15 stored XSS)', () => {
  const base = { agents: 3, color: '#00e572', glow: 'rgba(0, 229, 114, 0.4)', size: 1.5 };

  it('renders a malicious tenant name as inert text, not HTML', () => {
    const payload = '<img src=x onerror="window.__xss=1"><script>window.__xss=2</script>';
    const el = createGatewayNodeElement({ ...base, name: payload });

    expect(el.querySelector('img')).toBeNull();
    expect(el.querySelector('script')).toBeNull();
    expect(el.textContent).toContain(payload);
    expect((window as unknown as { __xss?: number }).__xss).toBeUndefined();
  });

  it('does not use unsafe color values in styles', () => {
    const el = createGatewayNodeElement({
      ...base,
      name: 'x',
      color: 'red; background: url(javascript:alert(1))',
      glow: '</style><img src=x onerror=alert(1)>',
    });
    expect(el.outerHTML).not.toContain('javascript:');
    expect(el.querySelector('img')).toBeNull();
  });

  it('wires the click handler', () => {
    const onClick = vi.fn();
    const el = createGatewayNodeElement({ ...base, name: 'Acme' }, onClick);
    el.click();
    expect(onClick).toHaveBeenCalledTimes(1);
  });

  it('renders agent count and name as text', () => {
    const el = createGatewayNodeElement({ ...base, name: 'Acme', agents: 7 });
    expect(el.textContent).toContain('Acme');
    expect(el.textContent).toContain('7 agents');
  });
});
