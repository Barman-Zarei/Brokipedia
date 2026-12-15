import type { LLMProvider } from './llm';
import { parseJsonLoose } from './llm';
import type { Claim } from './verify';

/** Deep-mode semantic check: label opinions/forecasts and find directly contradicting claims. Output is validated, never trusted blindly. */
export async function factCheck(llm: LLMProvider, claims: Claim[]): Promise<{ opinions: number[]; conflicts: Array<[number, number]> }> {
  const list = claims.slice(0, 10);
  if (list.length < 2) return { opinions: [], conflicts: [] };
  try {
    const r = parseJsonLoose<{ opinions?: unknown; conflicts?: unknown }>(await llm.chat([
      { role: 'system', content: 'You compare numbered claims from different sources. Reply JSON only: {"opinions":[indexes that are opinions, predictions or value judgments rather than checkable facts],"conflicts":[[i,j],...pairs that directly contradict each other]}. Be conservative; use indexes only.' },
      { role: 'user', content: list.map((c, i) => `${i}. [${c.domain}] ${c.text}`).join('\n') },
    ], { json: true, maxTokens: 250 }));
    const ok = (n: unknown): n is number => Number.isInteger(n) && (n as number) >= 0 && (n as number) < list.length;
    const opinions = Array.isArray(r?.opinions) ? (r!.opinions as unknown[]).filter(ok) : [];
    const conflicts = Array.isArray(r?.conflicts) ? (r!.conflicts as unknown[]).filter((p): p is [number, number] => Array.isArray(p) && p.length === 2 && ok(p[0]) && ok(p[1]) && p[0] !== p[1]) : [];
    return { opinions, conflicts };
  } catch { return { opinions: [], conflicts: [] }; }
}
