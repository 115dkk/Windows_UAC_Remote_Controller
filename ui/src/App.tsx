// SPDX-License-Identifier: GPL-2.0-or-later
import { useEffect, useRef, useState } from 'react';
import { TaskbarSuggestion } from './TaskbarSuggestion';
import type { TaskbarBridge } from './TaskbarSuggestion';
import type { AppSnapshot, ControllerBridge, PairedDeviceView, ServiceAction } from './contracts';
import { ActivityPanel, DevicesPanel } from './CollectionPanels';
import { ConfirmDialog } from './ConfirmDialog';
import type { Confirmation } from './ConfirmDialog';
import { Icon } from './icons';
import type { IconName } from './icons';
import { deviceLabel, ko, policyUnavailableText, policyUnavailableTitleText, serviceActionText, serviceConfirmText } from './messages';
import { PolicyEditor } from './PolicyEditor';
import { PhoneServicePanel } from './PhoneServicePanel';
import { PairingEntry } from './PairingEntry';
import { hasNoPairedPc, hasPairedPc } from './phoneConnection';
import { RequestPanel } from './RequestPanel';
import type { PendingDecision } from './RequestPanel';
import { useDecisionReceipts } from './decisionFeedback';
import { usePcConnectionClock } from './pcConnection';
import { EmptyState, MobileNotices, ServicePanel } from './StatusPanels';
import { ExternalAccessPanel } from './ExternalAccessPanel';
import { ParkedPromptSection } from './ParkedPromptSettings';
import { useController } from './useController';
import { tr, useLanguage } from './i18n';
import { LanguageSettings } from './LanguageSettings';
import { WatcherNotice } from './WatcherNotice';
import { RepairNotice } from './RepairNotice';
import { repairNoticeKind } from './repairNoticeText';

export type ClientPage = 'status' | 'devices' | 'network' | 'activity' | 'requests' | 'schedule';
interface NavItem { readonly page: ClientPage; readonly label: string; readonly icon: IconName; readonly available: boolean }

function navigationFor(snapshot: AppSnapshot): readonly NavItem[] {
  const phone = snapshot.platform === 'android';
  const devices: NavItem = { page: 'devices', label: phone ? ko.computers : ko.phones, icon: phone ? 'pc' : 'phone', available: !phone || snapshot.dataAvailability.devices === 'available' };
  // Diagnostics remain reachable even when native activity data is unavailable.
  const activity: NavItem = { page: 'activity', label: phone ? ko.phoneActivity : ko.activity, icon: 'history', available: true };
  return phone ? [
    // Request recovery remains reachable even while native inventory is unknown.
    { page: 'requests', label: ko.requests, icon: 'request', available: true },
    devices, { page: 'schedule', label: ko.schedule, icon: 'clock', available: true }, activity,
  ] : [{ page: 'status', label: ko.status, icon: 'pc', available: true }, devices,
    { page: 'network', label: ko.network, icon: 'globe', available: true }, activity];
}

export function App({ bridge, initialPage, taskbarClient }: { bridge: ControllerBridge; initialPage?: ClientPage; taskbarClient?: TaskbarBridge | undefined }) {
  const language = useLanguage();
  const [settingsOpen,setSettingsOpen] = useState(false);
  useEffect(() => {
    document.documentElement.lang = language.locale;
    document.documentElement.dir = language.locale === 'ar' ? 'rtl' : 'ltr';
    document.title = tr('UAC 원격 승인');
  }, [language]);
  const controller = useController(bridge);
  const { readDetails } = controller;
  const [navigationState, setNavigationState] = useState<{ page: ClientPage | null; reviewKey: string | null }>({ page: initialPage ?? null, reviewKey: null });
  const [confirmation, setConfirmation] = useState<Confirmation | null>(null);
  const { snapshot, refreshing, busy, stale, error, notice } = controller;
  // App-session memory that outlives the requests page: body-free receipts and
  // when a PC was last seen connected. Neither is consulted by any command.
  const decisions = useDecisionReceipts(snapshot);
  const connectionClock = usePcConnectionClock(snapshot, controller.requestObservedAt, snapshot?.requestCatalog?.connection);
  const [decisionTap, setDecisionTap] = useState<PendingDecision | null>(null);
  const phone = snapshot?.platform === 'android';
  const review = snapshot?.requestReview;
  const reviewKey = review ? `${review.revision}:${review.locator}` : null;
  const newReview = reviewKey !== null && reviewKey !== navigationState.reviewKey;
  if (newReview) setNavigationState({ page: 'requests', reviewKey });
  const page = newReview ? 'requests' : navigationState.page ?? (phone ? 'requests' : 'status');
  function navigate(next: ClientPage) {
    controller.dismissScannerReturnFocus();
    setNavigationState({ page: next, reviewKey });
  }
  const disabled = stale || busy !== null;
  const scannerButton = useRef<HTMLButtonElement>(null);
  const scannerFocusHandled = useRef({ owner: bridge, revision: 0 });
  useEffect(() => {
    if (scannerFocusHandled.current.owner !== bridge) scannerFocusHandled.current = { owner: bridge, revision: 0 };
    if (controller.scannerFocusRevision <= scannerFocusHandled.current.revision) return;
    scannerFocusHandled.current.revision = controller.scannerFocusRevision;
    if (!phone || (page !== 'requests' && page !== 'schedule')) return;
    const restore = () => {
      const focused = document.activeElement;
      if (focused !== document.body && focused !== document.documentElement && focused !== scannerButton.current) return;
      if (document.visibilityState === 'visible' && document.hasFocus() && !disabled
        && snapshot?.mobile?.canOpenPairingScanner === true) scannerButton.current?.focus();
    };
    restore();
    window.addEventListener('focus', restore, { once: true });
    return () => window.removeEventListener('focus', restore);
  }, [bridge, controller.scannerFocusRevision, disabled, page, phone, snapshot?.mobile?.canOpenPairingScanner]);
  function serviceAction(action: ServiceAction) {
    if (phone) {
      if (action === 'stop') setConfirmation({ title: ko.phoneStopTitle, body: ko.phoneStopBody, confirmLabel: ko.phoneStopAction, onConfirm: () => { void controller.run({ kind: 'service', action: 'stop' }); } });
      else if (action === 'start') void controller.run({ kind: 'service', action: 'start' });
      return;
    }
    const copy = serviceConfirmText[action];
    if (copy) setConfirmation({ ...copy, confirmLabel: serviceActionText[action], onConfirm: () => { void controller.run({ kind: 'service', action }); } });
    else void controller.run({ kind: 'service', action });
  }
  function removeDevice(device: PairedDeviceView) {
    setConfirmation({ title: phone ? tr('이 PC의 등록을 휴대폰에서 삭제하시겠습니까?') : ko.removeTitle,
      body: phone ? tr('이 휴대폰의 PC 등록만 삭제합니다. PC에 연결할 필요는 없습니다. 다시 사용하려면 QR 또는 USB로 등록하십시오.') : ko.removeBody,
      subject: deviceLabel(device, !phone), confirmLabel: ko.removeDevice,
      onConfirm: () => { void controller.run({ kind: 'remove', deviceId: device.id }); } });
  }
  function clearActivity() {
    setConfirmation({ title: ko.clearTitle, body: ko.clearBody, confirmLabel: ko.clearActivity, onConfirm: () => { void controller.run({ kind: 'clear' }); } });
  }
  // A decision's own card shows what the tap started, so the generic line stays quiet.
  const feedback = busy ? (busy === 'policy' ? ko.saving : busy === 'decision' ? null : ko.pending) : notice && tr(notice);
  const refreshLabel = refreshing ? ko.refreshing : ko.refresh;
  const refreshButton = <div className="header-actions"><button className="button quiet refresh-button" type="button" aria-label={refreshLabel} title={refreshLabel} disabled={refreshing || busy !== null} onClick={() => { void controller.refresh(true); }}><Icon name="refresh" /><span className="refresh-label">{refreshLabel}</span></button><button className="button quiet app-settings-button" type="button" aria-label={tr('앱 설정')} title={tr('앱 설정')} aria-haspopup="dialog" disabled={busy !== null || confirmation !== null} onClick={() => setSettingsOpen(true)}><Icon name="settings" /></button></div>;

  const settingsDialog = settingsOpen && <LanguageSettings onClose={() => setSettingsOpen(false)} />;
  if (!snapshot) return <div className="launch-shell"><main id="main-content" className="launch-content" aria-busy={refreshing}><div className="launch-brand"><img className="app-logo" src="/app-logo.svg" alt="" /><span>{ko.appName}</span></div><div role={error ? 'alert' : 'status'}><EmptyState icon={error ? 'alert' : 'pc'} title={error ? ko.unexpectedTitle : ko.loadingTitle} description={error ? tr(error.message) : ko.loadingBody}>{error?.nextAction && <p className="supporting-text">{tr(error.nextAction)}</p>}</EmptyState></div>{error && <div className="launch-actions">{refreshButton}</div>}</main>{settingsDialog}</div>;
  if (snapshot.platform === 'unsupported') return <div className="launch-shell"><main id="main-content" className="launch-content"><EmptyState icon="pc" title={ko.unsupportedTitle} description={ko.unsupportedBody} />{refreshButton}</main>{settingsDialog}</div>;

  const items = navigationFor(snapshot);
  const title = !phone && page === 'status' ? ko.appName
    : items.find((item) => item.page === page)?.label ?? (phone ? ko.requests : ko.status);
  const description = page === 'schedule' ? ko.scheduleIntro
    : !phone && page === 'network' ? ko.networkIntro
      : page === 'requests' && snapshot.requests.some(request => request.state === 'pending')
        && snapshot.dataAvailability.requests === 'available' ? ko.requestIntro : null;
  const navigation = <aside className="navigation-shell">
    <div className="app-brand"><img className="app-logo" src="/app-logo.svg" alt="" /><span>{ko.appName}</span></div>
    <nav aria-label={ko.navigation}>{items.map((item) => item.available
      ? <button key={item.page} type="button" className={`navigation-item ${page === item.page ? 'current' : ''}`} aria-current={page === item.page ? 'page' : undefined} onClick={() => navigate(item.page)}><Icon name={item.icon} /><span>{item.label}</span></button>
      : <button key={item.page} type="button" disabled className="navigation-item passive"><Icon name={item.icon} /><span>{item.label}{' '}<small>{ko.unavailable}</small></span></button>)}</nav>
  </aside>;

  const main = <main id="main-content" className="main-scroll" tabIndex={-1}>
    <div className="page-content">
      <header className="page-header"><h1 tabIndex={-1}>{title}</h1>{refreshButton}{description && <p className="page-description">{description}</p>}</header>
      {stale && <p className="stale-label"><Icon name="alert" />{ko.stale}</p>}
      {/* A refusal that repeats the snapshot's own issue is already shown below. */}
      {error && !(snapshot.issue?.message === error.message && snapshot.issue.nextAction === error.nextAction)
        && <section className="notice-box error" role="alert"><Icon name="alert" />{error.nextAction
          ? <div><p>{tr(error.message)}</p><p className="supporting-text">{tr(error.nextAction)}</p></div>
          : <p>{tr(error.message)}</p>}</section>}
      {snapshot.issue && <section className="notice-box warning" role="alert"><Icon name="alert" /><div><p>{tr(snapshot.issue.message)}</p>{snapshot.issue.nextAction && <p className="supporting-text">{tr(snapshot.issue.nextAction)}</p>}</div></section>}
      {/* Repair advice names the cause and the remedy; the watcher notice would repeat it. */}
      {!phone && (repairNoticeKind(snapshot, stale)
        ? <RepairNotice snapshot={snapshot} stale={stale} disabled={disabled} onRepair={() => serviceAction('repair')} />
        : <WatcherNotice snapshot={snapshot} stale={stale} />)}
      <div className={`global-feedback ${feedback ? 'has-feedback' : ''}`} role="status" aria-live="polite" aria-atomic="true">{feedback}</div>
      {!phone && page === 'status' && <ServicePanel snapshot={snapshot} disabled={disabled} stale={stale} onAction={serviceAction} onOpenNetwork={() => navigate('network')} />}
      {!phone && page === 'status' && <ParkedPromptSection read={controller.readParkedPromptHandling} snapshot={snapshot} disabled={disabled} onSave={(handling) => controller.run({ kind: 'parked-prompts', handling })} />}
      {!phone && page === 'status' && <TaskbarSuggestion client={taskbarClient} />}
      {phone && (page === 'requests' || page === 'schedule') && <MobileNotices mobile={snapshot.mobile} disabled={disabled} onOpenLock={() => { void controller.run({ kind: 'lock-settings' }); }} onOpenNotifications={() => { void controller.run({ kind: 'notification-settings' }); }} />}
      {phone && page === 'requests' && <RequestPanel snapshot={snapshot} disabled={disabled} readDetails={readDetails}
        decisions={decisions} pendingDecision={busy === 'decision' ? decisionTap : null} connectionClock={connectionClock}
        onDecision={(requestId, decision) => {
          // Choosing another request moves on from the receipts of finished ones.
          setDecisionTap({ requestId, decision });
          decisions.dismissUnlisted();
          void controller.run({ kind: 'decision', requestId, decision });
        }} onOpenScanner={() => { void controller.run({ kind: 'scan_pairing' }); }} onOpenUsb={() => { void controller.run({ kind: 'scan_pairing', transport: 'usb' }); }} scannerButtonRef={scannerButton} />}
      {phone && page === 'schedule' && !hasPairedPc(snapshot) && (hasNoPairedPc(snapshot) || snapshot.requestCatalog?.status !== 'ready') && <PairingEntry snapshot={snapshot} disabled={disabled} onOpenScanner={() => { void controller.run({ kind: 'scan_pairing' }); }} onOpenUsb={() => { void controller.run({ kind: 'scan_pairing', transport: 'usb' }); }} scannerButtonRef={scannerButton} />}
      {page === 'devices' && <DevicesPanel snapshot={snapshot} disabled={disabled} onPair={() => { void controller.run({ kind: phone ? 'scan_pairing' : 'pair' }); }} onPairUsb={() => { void controller.run({ kind: phone ? 'scan_pairing' : 'pair', transport: 'usb' }); }} onOpenStatus={() => navigate('status')} onOpenNetwork={() => navigate('network')} onRemove={removeDevice} />}
      {!phone && page === 'network' && <ExternalAccessPanel snapshot={snapshot} disabled={disabled} stale={stale} onSave={(access) => controller.run({ kind: 'external-access', access })} onSetRelay={(address) => controller.run({ kind: 'relay', address })} onOpenStatus={() => navigate('status')} />}
      {page === 'activity' && <ActivityPanel snapshot={snapshot} disabled={disabled} exporting={busy === 'diagnostics-export'} saving={busy === 'diagnostics-save'} onClear={clearActivity} onOpenDiagnostics={() => { void controller.run({ kind: 'diagnostics-folder' }); }} onExportDiagnostics={() => { void controller.run({ kind: 'diagnostics-export' }); }} onSaveDiagnostics={() => { void controller.run({ kind: 'diagnostics-save' }); }} />}
      {phone && <div hidden={page !== 'schedule'}><PhoneServicePanel service={snapshot.phoneService} disabled={disabled} onAction={serviceAction} /><PolicyEditor policy={snapshot.policy} available={snapshot.phoneService?.policyOwnerReady === true} unavailableTitle={policyUnavailableTitleText(snapshot.phoneService)} unavailableBody={policyUnavailableText(snapshot.phoneService)} disabled={disabled} saving={busy === 'policy'} onSave={async (policy) => {
        const result = await controller.run({ kind: 'policy', policy });
        return result?.policy ?? null;
      }} /></div>}
    </div>
  </main>;

  return <div className={`app-shell ${phone ? 'phone-shell' : 'desktop-shell'}`}><a className="skip-link" href="#main-content">{ko.skip}</a>{phone ? <>{main}{navigation}</> : <>{navigation}{main}</>}{confirmation && <ConfirmDialog confirmation={confirmation} onClose={() => setConfirmation(null)} />}{settingsDialog}</div>;
}
