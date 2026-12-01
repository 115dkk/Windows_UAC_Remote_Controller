// SPDX-License-Identifier: GPL-2.0-or-later
// PC status tab. What the service does with a UAC prompt Windows parked on the
// taskbar (ADR 0055). Saving runs the elevated service CLI; the shown value is
// always the one the service last reported, never the draft.
import { useCallback, useEffect, useId, useRef, useState } from 'react';
import type { FormEvent } from 'react';
import type { AppSnapshot, ControllerBridge, ParkedPromptHandling } from './contracts';
import { ko } from './messages';
import { networkOwnerAvailable } from './useController';
import { tr } from './i18n';
import { parkedPromptChoices as choices, parkedPromptText } from './parkedPrompt';


export function ParkedPromptSettings({ handling, available, unavailableHint, disabled, onSave }: {
  /** The service's reported value; null when it could not be read. */
  handling: ParkedPromptHandling | null;
  /** Whether the service can take a change now. */
  available: boolean;
  unavailableHint?: string | null;
  disabled: boolean;
  /** Resolves to the value the service reports after saving, or null. */
  onSave: (handling: ParkedPromptHandling) => Promise<ParkedPromptHandling | null>;
}) {
  const id = useId();
  // A null draft follows the reported value; a real draft survives refreshes.
  const [draft, setDraft] = useState<ParkedPromptHandling | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const submitLock = useRef(false);
  const value = draft ?? handling;
  const dirty = draft !== null && draft !== handling;

  async function save() {
    if (disabled || !available || submitLock.current || draft === null || !dirty) return;
    submitLock.current = true;
    setSubmitting(true);
    setError(null);
    try {
      const confirmed = await onSave(draft);
      // Keep the draft unless the service reports exactly this setting.
      if (confirmed === draft) setDraft(null);
      else setError(ko.saveFailure);
    } catch {
      setError(ko.saveFailure);
    } finally {
      submitLock.current = false;
      setSubmitting(false);
    }
  }
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    void save();
  }

  return <section className="network-section parked-prompt-settings" aria-labelledby={`${id}-heading`}>
    <form className="network-form" onSubmit={submit} noValidate>
      <fieldset className="network-choice" disabled={submitting}>
        <legend><h2 id={`${id}-heading`}>{tr(parkedPromptText.heading)}</h2></legend>
        <div className="surface network-card">
          <p className="supporting-text parked-prompt-intro">{tr(parkedPromptText.intro)}</p>
          {handling === null && draft === null && <p className="supporting-text">{tr(parkedPromptText.unknown)}</p>}
          <div className="network-modes">{choices.map((choice) => <label key={choice} className={`radio-option ${value === choice ? 'selected' : ''}`}>
            <input type="radio" name={`${id}-handling`} value={choice} checked={value === choice}
              aria-labelledby={`${id}-${choice}-title`} aria-describedby={`${id}-${choice}-description`}
              onChange={() => { setDraft(choice); setError(null); }} />
            <span><span id={`${id}-${choice}-title`} className="option-title">{tr(parkedPromptText.choice[choice].title)}</span>
              <span id={`${id}-${choice}-description`} className="option-description">{tr(parkedPromptText.choice[choice].description)}</span></span>
          </label>)}</div>
          <div className="collection-actions"><button type="submit" className="button primary"
            disabled={disabled || !available || submitting || !dirty}>{submitting ? ko.saving : ko.save}</button></div>
          {!available && unavailableHint && <p className="supporting-text network-note">{unavailableHint}</p>}
          {error && <p className="field-error" role="alert">{error}</p>}
        </div>
      </fieldset>
    </form>
  </section>;
}

/** Reads the service's value when the PC status tab shows and after each save. */
export function ParkedPromptSection({ bridge, snapshot, disabled, onSave }: {
  bridge: ControllerBridge; snapshot: AppSnapshot; disabled: boolean;
  onSave: (handling: ParkedPromptHandling) => Promise<AppSnapshot | null>;
}) {
  const [handling, setHandling] = useState<ParkedPromptHandling | null>(null);
  const serviceState = snapshot.service?.state ?? null;
  const read = useCallback(async (): Promise<ParkedPromptHandling | null> => {
    if (!bridge.queryParkedPromptHandling) return null;
    try {
      return await bridge.queryParkedPromptHandling();
    } catch {
      return null;
    }
  }, [bridge]);
  useEffect(() => {
    let live = true;
    void read().then((value) => { if (live) setHandling(value); });
    return () => { live = false; };
  }, [read, serviceState]);
  if (snapshot.platform !== 'windows') return null;
  const available = networkOwnerAvailable(snapshot);
  const unavailableHint = snapshot.service?.controlHint === 'needs_installer' ? ko.pairingPcInstallFirst : ko.pairingPcCheck;
  return <ParkedPromptSettings handling={handling} available={available} unavailableHint={unavailableHint} disabled={disabled}
    onSave={async (next) => {
      const saved = await onSave(next);
      if (!saved || saved.issue) return null;
      const confirmed = await read();
      setHandling(confirmed);
      return confirmed;
    }} />;
}
