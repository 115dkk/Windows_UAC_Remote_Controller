// SPDX-License-Identifier: GPL-2.0-or-later
// Synthetic values only. No service, registry or UAC prompt.
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { ko } from './messages';
import { parkedPromptText } from './parkedPrompt';
import { ParkedPromptSettings } from './ParkedPromptSettings';

const deny = parkedPromptText.choice['deny-after-deadline'];
const keep = parkedPromptText.choice['keep-waiting'];

describe('parked UAC prompt setting', () => {
  it('shows the reported value and saves only a change', async () => {
    const user = userEvent.setup();
    const onSave = vi.fn().mockResolvedValue('keep-waiting');
    render(<ParkedPromptSettings handling="deny-after-deadline" available disabled={false} onSave={onSave} />);
    expect(screen.getByRole('heading', { name: parkedPromptText.heading })).toBeInTheDocument();
    expect(screen.getByRole('radio', { name: deny.title })).toBeChecked();
    expect(screen.getByRole('radio', { name: deny.title })).toHaveAccessibleDescription(deny.description);
    const save = screen.getByRole('button', { name: ko.save });
    expect(save).toBeDisabled();
    await user.click(screen.getByRole('radio', { name: keep.title }));
    expect(save).toBeEnabled();
    await user.click(save);
    expect(onSave).toHaveBeenCalledWith('keep-waiting');
    expect(screen.queryByRole('alert')).toBeNull();
  });

  it('keeps the choice and reports a failure when the service does not confirm it', async () => {
    const user = userEvent.setup();
    const onSave = vi.fn().mockResolvedValue(null);
    render(<ParkedPromptSettings handling="deny-after-deadline" available disabled={false} onSave={onSave} />);
    await user.click(screen.getByRole('radio', { name: keep.title }));
    await user.click(screen.getByRole('button', { name: ko.save }));
    expect(screen.getByRole('alert')).toHaveTextContent(ko.saveFailure);
    expect(screen.getByRole('radio', { name: keep.title })).toBeChecked();
  });

  it('says when the current value is unknown and blocks saving while the service cannot take it', () => {
    render(<ParkedPromptSettings handling={null} available={false} unavailableHint={ko.pairingPcCheck} disabled={false} onSave={vi.fn()} />);
    expect(screen.getByText(parkedPromptText.unknown)).toBeInTheDocument();
    expect(screen.getByRole('radio', { name: deny.title })).not.toBeChecked();
    expect(screen.getByRole('radio', { name: keep.title })).not.toBeChecked();
    expect(screen.getByRole('button', { name: ko.save })).toBeDisabled();
    expect(screen.getByText(ko.pairingPcCheck)).toBeInTheDocument();
  });
});
