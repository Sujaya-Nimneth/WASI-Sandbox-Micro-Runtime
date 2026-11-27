import { render, screen, fireEvent } from '@testing-library/react';
import { useState } from 'react';
import { describe, expect, it } from 'vitest';
import { OutputTabs } from '../components/OutputTabs';
import { PolicyPanel } from '../components/PolicyPanel';
import { validateWasmBytes } from '../lib/sandboxClient';
import { PolicySpec, TraceEvent, VfsDiff, createDefaultPolicy } from '../types/sandbox';

function PolicyPanelHarness({ onUpdate }: { onUpdate: (p: PolicySpec) => void }) {
  const [policy, setPolicy] = useState<PolicySpec>(() => createDefaultPolicy());
  return (
    <PolicyPanel
      policy={policy}
      onChange={(next) => {
        setPolicy(next);
        onUpdate(next);
      }}
    />
  );
}

describe('WASI Sandbox Playground AT-7.2', () => {
  it('updates PolicySpec JSON deterministically from PolicyPanel controls', () => {
    let latest: PolicySpec = createDefaultPolicy();
    render(
      <PolicyPanelHarness
        onUpdate={(p) => {
          latest = p;
        }}
      />
    );

    const fuelInput = screen.getByLabelText('Fuel Limit');
    fireEvent.change(fuelInput, { target: { value: '123456' } });
    expect(latest.cpu.fuel_limit).toBe(123_456);

    const timeoutInput = screen.getByLabelText('Timeout (ms)');
    fireEvent.change(timeoutInput, { target: { value: '5000' } });
    expect(latest.cpu.wall_timeout_ms).toBe(5000);

    const memInput = screen.getByLabelText('Max Memory (MB)');
    fireEvent.change(memInput, { target: { value: '32' } });
    expect(latest.memory.max_linear_memory_bytes).toBe(32 * 1024 * 1024);

    fireEvent.click(screen.getByRole('button', { name: 'CoW' }));
    expect(latest.vfs.mode).toBe('copy_on_write');

    const vfsQuotaInput = screen.getByLabelText('VFS Quota (KB)');
    fireEvent.change(vfsQuotaInput, { target: { value: '2048' } });
    expect(latest.vfs.quota_bytes).toBe(2048 * 1024);

    fireEvent.click(screen.getByLabelText('Deterministic Replay Mode'));
    expect(latest.replay.deterministic).toBe(true);

    fireEvent.click(screen.getByLabelText(/HTTP Egress/i));
    expect(latest.http.enabled).toBe(true);

    const domainInput = screen.getByLabelText('Domain Allowlist');
    fireEvent.change(domainInput, { target: { value: 'httpbin.org' } });
    fireEvent.click(screen.getByRole('button', { name: 'Add allowed domain' }));
    expect(latest.http.allowed_domains).toContain('httpbin.org');
  });

  it('rejects oversized (>5 MiB) and non-wasm binaries client-side', () => {
    const tooLarge = new Uint8Array(5 * 1024 * 1024 + 1);
    tooLarge.set([0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00]);
    const bigResult = validateWasmBytes(tooLarge);
    expect(bigResult.valid).toBe(false);
    expect(bigResult.error).toMatch(/5 MiB/i);

    const badMagic = new Uint8Array([0x7f, 0x45, 0x4c, 0x46, 0x01, 0x02, 0x03, 0x04]);
    const badResult = validateWasmBytes(badMagic);
    expect(badResult.valid).toBe(false);
    expect(badResult.error).toMatch(/magic header/i);

    const validHeader = new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00]);
    expect(validateWasmBytes(validHeader).valid).toBe(true);
  });

  it('filters Hostcall Trace events and renders VFS Diff entries cleanly', () => {
    const events: TraceEvent[] = [
      {
        seq: 1,
        offset_us: 120,
        timestamp: '2026-11-27T00:00:00Z',
        category: 'filesystem',
        op: 'open_at',
        target: '/work/report.json',
        decision: 'allowed',
        matched_rule: 'vfs.copy_on_write',
        detail: {},
      },
      {
        seq: 2,
        offset_us: 240,
        timestamp: '2026-11-27T00:00:00Z',
        category: 'http',
        op: 'send_request',
        target: 'http://169.254.169.254/latest/meta-data/',
        decision: 'denied',
        matched_rule: 'http.ssrf_guard',
        detail: {},
      },
    ];
    const diff: VfsDiff = {
      created_count: 1,
      modified_count: 0,
      deleted_count: 1,
      net_byte_delta: 42,
      entries: [
        {
          change: 'created',
          path: '/work/report.json',
          size_bytes: 64,
          sha256: 'abc',
          preview: '{"ok":true}',
        },
        {
          change: 'deleted',
          path: '/fixtures/temp.log',
          old_size_bytes: 22,
          old_sha256: 'def',
        },
      ],
    };

    render(
      <OutputTabs
        stdout="hello sandbox"
        stderr=""
        status={{ type: 'exited', value: 0 }}
        errorBanner={null}
        traceEvents={events}
        droppedTraceEvents={0}
        vfsDiff={diff}
        report={null}
      />
    );

    expect(screen.getByText('hello sandbox')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Hostcall Trace/i }));
    expect(screen.getByText('/work/report.json')).toBeInTheDocument();
    expect(screen.getByText('http.ssrf_guard')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'denied' }));
    expect(screen.queryByText('/work/report.json')).not.toBeInTheDocument();
    expect(screen.getByText('http://169.254.169.254/latest/meta-data/')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /VFS Diff/i }));
    expect(screen.getByText('+1 created')).toBeInTheDocument();
    expect(screen.getByText('-1 deleted')).toBeInTheDocument();
    expect(screen.getByText('/work/report.json')).toBeInTheDocument();
  });
});
