// SPDX-License-Identifier: GPL-2.0-or-later
// Synthetic single-slot admission. No service, elevation or UAC prompt.
// The PC app admits one native call at a time and refuses another as app_busy.
// The parked-prompt read used to run beside the controller's queue, so it met
// the periodic read or the save and came back busy (1.16.1 on the owner's PC).
import { act, fireEvent, render, renderHook, screen, waitFor } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { App } from './App';
import type { AppSnapshot, ControllerBridge, ParkedPromptHandling } from './contracts';
import { ko } from './messages';
import { parkedPromptText } from './parkedPrompt';
import { createQaBridge, qaCase } from './qa-fixtures';
import { useController } from './useController';

function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((done) => { resolve = done; });
  return { promise, resolve };
}

function singleSlotBridge(snapshot: AppSnapshot) {
  let held = false;
  let handling: ParkedPromptHandling = 'deny-after-deadline';
  const refused: string[] = [];
  const gates: { snapshot: ReturnType<typeof deferred<void>> | null; save: ReturnType<typeof deferred<void>> | null } = { snapshot: null, save: null };
  function admit<T>(name: string, gate: Promise<void> | null, answer: () => T): Promise<T> {
    if (held) {
      refused.push(name);
      return Promise.reject(Object.assign(new Error('synthetic native busy'), { code: 'app_busy' }));
    }
    held = true;
    return (gate ?? Promise.resolve()).then(answer).finally(() => { held = false; });
  }
  const queryParkedPromptHandling = vi.fn(() => admit('query', null, () => handling));
  const bridge: ControllerBridge = {
    ...createQaBridge(snapshot),
    snapshot: () => admit('snapshot', gates.snapshot?.promise ?? null, () => snapshot),
    queryParkedPromptHandling,
    setParkedPromptHandling: (next) => admit('save', gates.save?.promise ?? null, () => { handling = next; return snapshot; }),
  };
  return { bridge, refused, gates, queryParkedPromptHandling };
}

async function ready(bridge: ControllerBridge) {
  const hook = renderHook(() => useController(bridge));
  await waitFor(() => expect(hook.result.current.snapshot).not.toBeNull());
  return hook;
}

describe('the parked-prompt read shares the controller queue', () => {
  const snapshot = qaCase('desktop-relay-listening').snapshot;

  it('waits for a read in flight instead of meeting it at native admission', async () => {
    const test = singleSlotBridge(snapshot);
    const { result } = await ready(test.bridge);
    test.gates.snapshot = deferred<void>();
    let reading!: Promise<void>;
    act(() => { reading = result.current.refresh(); });
    let value!: Promise<ParkedPromptHandling | null>;
    act(() => { value = result.current.readParkedPromptHandling(); });
    expect(test.queryParkedPromptHandling).not.toHaveBeenCalled();
    await act(async () => { test.gates.snapshot!.resolve(); await reading; });
    await expect(value).resolves.toBe('deny-after-deadline');
    expect(test.refused).toEqual([]);
  });

  it('confirms a save after the save lets go of admission', async () => {
    const test = singleSlotBridge(snapshot);
    const { result } = await ready(test.bridge);
    test.gates.save = deferred<void>();
    let saving!: Promise<AppSnapshot | null>;
    act(() => { saving = result.current.run({ kind: 'parked-prompts', handling: 'keep-waiting' }); });
    let confirmed!: Promise<ParkedPromptHandling | null>;
    act(() => { confirmed = result.current.readParkedPromptHandling(); });
    await act(async () => { await Promise.resolve(); });
    expect(test.queryParkedPromptHandling).not.toHaveBeenCalled();
    await act(async () => { test.gates.save!.resolve(); await saving; });
    await expect(saving).resolves.not.toBeNull();
    await expect(confirmed).resolves.toBe('keep-waiting');
    expect(test.refused).toEqual([]);
  });

  it('reads the setting on the PC status page after a read in flight, not beside it', async () => {
    const test = singleSlotBridge(snapshot);
    render(<App bridge={test.bridge} initialPage="network" />);
    const status = await screen.findByRole('button', { name: ko.status });
    test.gates.snapshot = deferred<void>();
    fireEvent(window, new Event('focus'));
    fireEvent.click(status);
    expect(await screen.findByRole('heading', { name: parkedPromptText.heading })).toBeInTheDocument();
    expect(test.queryParkedPromptHandling).not.toHaveBeenCalled();
    await act(async () => { test.gates.snapshot!.resolve(); await Promise.resolve(); });
    await waitFor(() => expect(screen.getByRole('radio', { name: parkedPromptText.choice['deny-after-deadline'].title })).toBeChecked());
    expect(screen.queryByText(parkedPromptText.unknown)).toBeNull();
    expect(test.refused).toEqual([]);
  });
});
