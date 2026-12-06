import React from 'react';
import { AlertOctagon, CheckCircle2, FileKey2, RotateCcw, ShieldCheck, ShieldOff } from 'lucide-react';
import { MerkleProofResponseDto, MerkleStatusResponseDto } from '../types/forensic';
import { formatUtcTime, shortHash } from '../utils/forensicHelpers';

interface MerkleVerifierViewProps {
  status: MerkleStatusResponseDto;
  proof: MerkleProofResponseDto | null;
  onVerify: () => void;
  onSimulateTamper: (leafIndex?: number) => void;
  onRestore: () => void;
  onInspectProof: (leafIndex: number) => void;
}

export const MerkleVerifierView: React.FC<MerkleVerifierViewProps> = ({
  status,
  proof,
  onVerify,
  onSimulateTamper,
  onRestore,
  onInspectProof,
}) => {
  return (
    <div className="space-y-4">
      {/* Clean Hero Integrity Card */}
      <div
        className={`rounded-xl p-5 border flex flex-wrap items-center justify-between gap-4 ${
          status.integrityValid
            ? 'bg-emerald-950/20 border-emerald-500/40'
            : 'bg-rose-950/35 border-rose-500/50'
        }`}
      >
        <div className="flex items-start gap-3.5">
          {status.integrityValid ? (
            <ShieldCheck className="w-8 h-8 text-emerald-400 shrink-0" />
          ) : (
            <AlertOctagon className="w-8 h-8 text-rose-400 shrink-0 animate-pulse" />
          )}
          <div>
            <h2 className="text-base font-semibold text-white">
              {status.integrityValid
                ? 'Forensic Audit Trail: Tamper-Free & Verified'
                : 'ALERT: Unauthorized Log Modification Detected!'}
            </h2>
            <p className="text-xs text-slate-300 mt-1">{status.statusMessage}</p>
            <div className="mt-2.5 flex flex-wrap gap-3 text-xs font-mono">
              <span className="px-2.5 py-1 rounded bg-slate-950/80 border border-slate-800 text-slate-300">
                Anchored Root: <strong className="text-emerald-300">{shortHash(status.anchoredRoot, 18)}</strong>
              </span>
              <span className="px-2.5 py-1 rounded bg-slate-950/80 border border-slate-800 text-slate-300">
                Live Check:{' '}
                <strong className={status.integrityValid ? 'text-cyan-300' : 'text-rose-400'}>
                  {shortHash(status.currentComputedRoot, 18)}
                </strong>
              </span>
            </div>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            onClick={onVerify}
            className="flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-medium cursor-pointer"
          >
            <CheckCircle2 className="w-3.5 h-3.5" />
            <span>Verify Chain</span>
          </button>
          <button
            onClick={() => onSimulateTamper()}
            className="flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-rose-600 hover:bg-rose-500 text-white text-xs font-medium cursor-pointer"
          >
            <ShieldOff className="w-3.5 h-3.5" />
            <span>Simulate Tampering</span>
          </button>
          {!status.integrityValid && (
            <button
              onClick={onRestore}
              className="flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-600 text-xs font-medium cursor-pointer"
            >
              <RotateCcw className="w-3.5 h-3.5" />
              <span>Restore Clean Log</span>
            </button>
          )}
        </div>
      </div>

      {/* Ledger & Proof Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="lg:col-span-2 rounded-xl bg-slate-900/65 border border-slate-800/90 p-4">
          <h3 className="text-sm font-semibold text-white mb-3">
            Chained Forensic Events ({status.totalLeaves} Total)
          </h3>

          <div className="overflow-x-auto max-h-[380px] overflow-y-auto">
            <table className="w-full text-xs text-left">
              <thead className="text-[11px] text-slate-400 border-b border-slate-800 sticky top-0 bg-slate-900">
                <tr>
                  <th className="py-2 pr-2">#</th>
                  <th className="py-2 px-2">Time</th>
                  <th className="py-2 px-2">Event</th>
                  <th className="py-2 px-2">Status</th>
                  <th className="py-2 pl-2">Proof</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70 font-mono">
                {status.recentEntries.slice(0, 12).map((entry) => (
                  <tr
                    key={entry.index}
                    className={!entry.valid ? 'bg-rose-950/35' : 'hover:bg-slate-800/35'}
                  >
                    <td className="py-2 pr-2 text-slate-400">{entry.index}</td>
                    <td className="py-2 px-2 text-slate-300 text-[11px]">{formatUtcTime(entry.timestamp)}</td>
                    <td className="py-2 px-2 text-slate-200 max-w-[260px] truncate">
                      {entry.subject} → {entry.relationship} → {entry.object}
                    </td>
                    <td className="py-2 px-2">
                      {entry.valid ? (
                        <span className="text-emerald-400 text-[10px] px-2 py-0.5 rounded bg-emerald-500/15 border border-emerald-500/30">
                          VALID
                        </span>
                      ) : (
                        <span className="text-rose-400 text-[10px] px-2 py-0.5 rounded bg-rose-500/20 border border-rose-500/40">
                          TAMPERED
                        </span>
                      )}
                    </td>
                    <td className="py-2 pl-2">
                      <button
                        onClick={() => onInspectProof(entry.index)}
                        className="text-[11px] text-cyan-400 hover:underline cursor-pointer"
                      >
                        Verify
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        <div className="rounded-xl bg-slate-900/65 border border-slate-800/90 p-4 space-y-3">
          <div className="flex items-center gap-2">
            <FileKey2 className="w-4 h-4 text-cyan-400" />
            <h3 className="text-sm font-semibold text-white">Cryptographic Inclusion Proof</h3>
          </div>

          {proof ? (
            <div className="space-y-2.5 text-xs font-mono">
              <div className="p-3 rounded-lg bg-slate-950/75 border border-slate-800 space-y-1">
                <div className="text-slate-400">
                  Event #: <span className="text-white">{proof.leafIndex}</span>
                </div>
                <div className="text-slate-400">
                  Fingerprint: <span className="text-cyan-300">{shortHash(proof.leafHash, 18)}</span>
                </div>
                <div className="text-slate-400">
                  Result:{' '}
                  <span className={proof.verified ? 'text-emerald-400' : 'text-rose-400'}>
                    {proof.verified ? 'VERIFIED TO ROOT' : 'MISMATCH'}
                  </span>
                </div>
              </div>

              <div className="space-y-1.5 max-h-56 overflow-y-auto">
                {proof.auditPath.map((step, i) => (
                  <div key={i} className="p-2 rounded bg-slate-950/70 border border-slate-800 text-[11px]">
                    <span className="text-amber-300 mr-2">Step {i + 1}</span>
                    <span className="text-slate-300">{shortHash(step.siblingHash, 22)}</span>
                  </div>
                ))}
              </div>
            </div>
          ) : (
            <p className="text-xs text-slate-400 leading-relaxed">
              Click &ldquo;Verify&rdquo; next to any event to inspect how its SHA-256 hash links mathematically up to the
              Merkle Root.
            </p>
          )}
        </div>
      </div>
    </div>
  );
};
