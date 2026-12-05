// SPDX-License-Identifier: GPL-2.0-or-later
// Source copy for the parked-prompt setting; tr() looks these up in locales/.
import type { ParkedPromptHandling } from './contracts';

export const parkedPromptChoices: readonly ParkedPromptHandling[] = ['deny-after-deadline', 'keep-waiting'];

export const parkedPromptText = {
  heading: '작업 표시줄에서 기다리는 UAC 창',
  intro: '권한을 요청한 프로그램이 앞에 있지 않으면 Windows는 UAC 창을 띄우지 않고 작업 표시줄에서 대기시킵니다. 이 창은 휴대폰으로 승인할 수 없고, 창이 있는 동안에는 다른 UAC 요청이 열리지 않습니다.',
  unknown: '현재 설정을 확인하지 못했습니다.',
  choice: {
    'deny-after-deadline': {
      title: '바로 보안 데스크톱에 띄우고, 안 되면 2분 뒤 거부',
      description: '작업 표시줄에서 대기 중인 UAC 창을 바로 보안 데스크톱에 띄워 휴대폰에 승인 요청을 보냅니다. 띄우지 못하면 2분 뒤 [아니요]를 누른 것처럼 닫고, 기록에는 ‘요청 시간 만료’로 표시됩니다.',
    },
    'keep-waiting': {
      title: '작업 표시줄에 유지',
      description: 'PC에서 직접 누를 때까지 창이 그대로 있고, 그동안 다른 UAC 요청은 열리지 않습니다.',
    },
  },
} as const;
