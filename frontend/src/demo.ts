// Pure helpers that turn a /api/simulator/execute response into what the dashboard
// shows: the live Nonce -> Evidence -> Verify -> Authorize strip, the firmware
// comparison, and the outcome banner. Values always come from the real response.

import type { AuthenticationEvidence, VerificationResult } from './types';

export interface ProtocolRun {
  label: string;
  nonce: string | null;
  evidence: AuthenticationEvidence | null;
  result: VerificationResult | null;
}

export interface ScenarioOutcome {
  ok: boolean;
  reasonCode: string | null;
  run: ProtocolRun | null; // null when the scenario did not run the auth protocol
  sessionPrefix: string | null;
}

/** First `n` characters followed by an ellipsis (never the full value). */
export const shorten = (value: string | null | undefined, n = 16): string =>
  value ? `${value.slice(0, n)}…` : '—';

export function outcomeOf(label: string, res: any): ScenarioOutcome {
  // The replay scenario's meaningful result is the second (replayed) attempt.
  const result: VerificationResult | null = res.replay_attempt ?? res.verification_result ?? null;
  const evidence: AuthenticationEvidence | null = res.evidence_submitted ?? null;
  const nonce: string | null = res.challenge_nonce ?? evidence?.nonce ?? null;
  const run = result || evidence ? { label, nonce, evidence, result } : null;

  // A scenario-level status (sensor scenarios) wins over the auth result, because
  // e.g. expired_session authenticates successfully and is then rejected.
  const ok = typeof res.status === 'string' ? res.status === 'ACCEPTED' : Boolean(result?.authenticated);
  const reasonCode: string | null = ok ? null : (res.reason_code ?? result?.reason_code ?? null);
  const sessionPrefix: string | null =
    res.session_token_prefix ?? result?.session_token_prefix ?? null;
  return { ok, reasonCode, run, sessionPrefix };
}

export type FirmwareMatch = 'MATCH' | 'MISMATCH' | 'NONE';

export function compareFirmware(submitted?: string | null, expected?: string | null): FirmwareMatch {
  if (!submitted || !expected) return 'NONE';
  return submitted.trim().toLowerCase() === expected.trim().toLowerCase() ? 'MATCH' : 'MISMATCH';
}
