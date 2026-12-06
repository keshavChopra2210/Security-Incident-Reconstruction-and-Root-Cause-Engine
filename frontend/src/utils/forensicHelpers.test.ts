import { describe, expect, it } from 'vitest';
import { DEMO_EDGES, buildDemoRootCauseAnalysis, buildSnapshotFromEdges } from '../data/demoFallbackData';
import { shortHash, sliceEdgesChronologically } from './forensicHelpers';

describe('Forensic UI Utilities', () => {
  it('slices edges strictly chronologically for temporal playback', () => {
    const reversed = [...DEMO_EDGES].reverse();
    const sliced = sliceEdgesChronologically(reversed, 4);
    expect(sliced).toHaveLength(4);
    for (let i = 1; i < sliced.length; i++) {
      expect(sliced[i].timestamp >= sliced[i - 1].timestamp).toBe(true);
    }
  });

  it('builds graph snapshot with deduplicated entity degrees', () => {
    const snap = buildSnapshotFromEdges(DEMO_EDGES);
    expect(snap.totalEvents).toBe(DEMO_EDGES.length);
    expect(snap.anomalousEvents).toBeGreaterThan(5);
    expect(snap.nodes.length).toBeGreaterThan(5);
  });

  it('reconstructs Patient Zero and shortens hashes cleanly', () => {
    const analysis = buildDemoRootCauseAnalysis('198.51.100.77');
    expect(analysis.temporalConstraintsVerified).toBe(true);
    expect(analysis.rankedRootCauses[0].patientZero).toBe('185.220.101.4');
    expect(shortHash('abcdef1234567890', 6)).toBe('abcdef...');
  });
});
