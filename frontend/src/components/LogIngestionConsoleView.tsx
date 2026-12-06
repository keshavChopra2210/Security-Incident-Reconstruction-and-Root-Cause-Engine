import React, { useState } from 'react';
import { ChevronDown, ChevronUp, Send, Sparkles } from 'lucide-react';
import { IngestionResponse } from '../types/forensic';
import { severityBadgeClass } from '../utils/forensicHelpers';

interface LogIngestionConsoleViewProps {
  onIngest: (source: string, rawLog: string) => Promise<IngestionResponse[]>;
  loading: boolean;
}

const SAMPLES: Record<string, { label: string; source: string; payload: string }> = {
  customAny: {
    label: 'Custom Mixed Logs',
    source: 'CUSTOM',
    payload: `Dec 07 03:15:00 db-prod sshd[4412]: Failed password for root from 203.0.113.50 port 51234
{"src_ip":"203.0.113.50","action":"exploit","dst_ip":"10.40.182.15","dport":"443"}
src=10.40.182.15 dst=198.51.100.88 action=exfiltrated dport=8443`,
  },
  darpa98Batch: {
    label: 'DARPA-98 Logs (8 rows)',
    source: 'DARPA_98',
    payload: `1 07/31/1998 08:30:01 00:00:02 http 1024 80 172.016.112.050 192.168.001.010 0 -
2 07/31/1998 08:30:05 00:00:15 ftp 1025 21 172.016.112.050 192.168.001.020 0 -
3 07/31/1998 08:31:12 00:00:00 telnet 1030 23 192.168.001.030 172.016.114.050 1 neptune
4 07/31/1998 08:31:12 00:00:00 telnet 1031 23 192.168.001.030 172.016.114.050 1 neptune
5 07/31/1998 08:32:45 00:00:00 icmp - - 192.168.001.045 172.016.112.050 1 smurf
6 07/31/1998 08:35:10 00:00:01 finger 4412 79 207.253.084.013 172.016.112.050 1 satan
7 07/31/1998 08:40:22 00:00:04 http 2189 80 172.016.113.105 192.168.001.010 1 back
8 07/31/1998 08:42:00 00:01:12 smtp 3310 25 195.073.151.050 172.016.114.168 0 -`,
  },
  unswExploit: {
    label: 'UNSW-NB15 Exploit',
    source: 'UNSW_NB15',
    payload:
      '175.45.176.3,60311,149.171.126.18,80,tcp,INT,0.85,18400,240,254,0,4,0,http,95000000,1200,18,2,255,0,0,0,1022,120,0,0,0,0,1421927500,1421927501,1.2,0.5,0.1,0.05,0.05,0,6,0,0,0,1,1,1,1,1,1,1,Exploits,1',
  },
  sysmonInjection: {
    label: 'Windows Sysmon XML',
    source: 'SYSMON',
    payload:
      '<Event><System><EventID>1</EventID></System><EventData><Data Name="UtcTime">2026-12-07T02:10:00Z</Data><Data Name="ParentImage">outlook.exe</Data><Data Name="Image">powershell.exe</Data><Data Name="CommandLine">powershell.exe -EncodedCommand SQBFAFgA</Data><Data Name="ProcessId">5520</Data></EventData></Event>',
  },
};

export const LogIngestionConsoleView: React.FC<LogIngestionConsoleViewProps> = ({
  onIngest,
  loading,
}) => {
  const [source, setSource] = useState<string>('CUSTOM');
  const [rawLog, setRawLog] = useState<string>(SAMPLES.customAny.payload);
  const [results, setResults] = useState<IngestionResponse[]>([]);
  const [showRawJson, setShowRawJson] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      const res = await onIngest(source, rawLog);
      setResults(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to ingest telemetry');
    }
  };

  const latest = results.length > 0 ? results[results.length - 1] : null;

  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
      <form
        onSubmit={handleSubmit}
        className="rounded-xl bg-slate-900/65 border border-slate-800/90 p-5 space-y-4"
      >
        <div>
          <h2 className="text-base font-semibold text-white">Test Any Custom or Live Log</h2>
          <p className="text-xs text-slate-400">
            Paste any log line (or multiple lines) below to normalize, score, hash, and add to Neo4j.
          </p>
        </div>

        <div className="flex flex-wrap gap-1.5">
          {Object.entries(SAMPLES).map(([k, s]) => (
            <button
              key={k}
              type="button"
              onClick={() => {
                setSource(s.source);
                setRawLog(s.payload);
              }}
              className="flex items-center gap-1 px-2.5 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-[11px] text-slate-200 cursor-pointer"
            >
              <Sparkles className="w-3 h-3 text-cyan-400" />
              <span>{s.label}</span>
            </button>
          ))}
        </div>

        <div>
          <label className="block text-xs text-slate-400 mb-1">Log Format</label>
          <select
            value={source}
            onChange={(e) => setSource(e.target.value)}
            className="w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-xs text-white"
          >
            <option value="CUSTOM">Auto-Detect Any Format (JSON / Syslog / Key=Value / Text)</option>
            <option value="DARPA_98">DARPA-98 Connection List</option>
            <option value="UNSW_NB15">UNSW-NB15 CSV Flow</option>
            <option value="SYSMON">Windows Sysmon XML / JSON</option>
            <option value="AUDITD">Linux Auditd Syscall</option>
            <option value="THEIA">DARPA Theia CDM20 JSON</option>
          </select>
        </div>

        <div>
          <label className="block text-xs text-slate-400 mb-1">Raw Log Input</label>
          <textarea
            rows={7}
            value={rawLog}
            onChange={(e) => setRawLog(e.target.value)}
            className="w-full bg-slate-950 border border-slate-700 rounded-lg p-3 text-xs font-mono text-slate-200 focus:outline-none focus:border-cyan-500"
          />
        </div>

        {error && (
          <div className="p-2.5 rounded-lg bg-rose-950/50 border border-rose-500/40 text-xs text-rose-300">
            {error}
          </div>
        )}

        <button
          type="submit"
          disabled={loading || !rawLog.trim()}
          className="w-full py-2.5 px-4 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-semibold flex items-center justify-center gap-2 disabled:opacity-50 cursor-pointer"
        >
          <Send className="w-3.5 h-3.5" />
          <span>Analyze &amp; Add to Graph</span>
        </button>
      </form>

      {/* Clean Outcome Summary */}
      <div className="rounded-xl bg-slate-900/65 border border-slate-800/90 p-5 space-y-4">
        <div className="flex items-center justify-between">
          <h3 className="text-base font-semibold text-white">Analysis Result</h3>
          {results.length > 0 && (
            <span className="text-xs font-mono text-emerald-300">
              {results.length} event(s) added to graph
            </span>
          )}
        </div>

        {latest ? (
          <div className="space-y-3 text-xs">
            <div className="space-y-1.5 max-h-52 overflow-y-auto">
              {results.map((r, i) => (
                <div
                  key={i}
                  className="p-2.5 rounded-lg bg-slate-950/80 border border-slate-800 flex items-center justify-between gap-2"
                >
                  <div className="min-w-0">
                    <div className="font-mono text-slate-200 truncate">
                      {r.normalizedEvent.subject} →{' '}
                      <span className="text-cyan-300">{r.normalizedEvent.relationship}</span> →{' '}
                      {r.normalizedEvent.object}
                    </div>
                    <div className="text-[11px] text-slate-400 mt-0.5">
                      {r.mitreTactic} · {r.neo4jPersisted ? 'Saved to Neo4j' : 'Stored in Mirror'}
                    </div>
                  </div>
                  <span className={`px-2 py-0.5 rounded font-mono text-[10px] shrink-0 ${severityBadgeClass(r.severity)}`}>
                    {(r.anomalyScore * 100).toFixed(0)}% · {r.severity}
                  </span>
                </div>
              ))}
            </div>

            <button
              type="button"
              onClick={() => setShowRawJson(!showRawJson)}
              className="flex items-center gap-1.5 text-xs text-slate-400 hover:text-slate-200 cursor-pointer"
            >
              {showRawJson ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
              <span>{showRawJson ? 'Hide Technical Details' : 'Show Normalized JSON & Merkle Hash'}</span>
            </button>

            {showRawJson && (
              <pre className="p-3 rounded-lg bg-slate-950 border border-slate-800 text-[11px] text-slate-300 overflow-auto max-h-56">
                {JSON.stringify(
                  {
                    eventHash: latest.eventHash,
                    merkleRoot: latest.merkleRoot,
                    normalizedEvent: latest.normalizedEvent,
                  },
                  null,
                  2
                )}
              </pre>
            )}
          </div>
        ) : (
          <p className="text-xs text-slate-400 leading-relaxed">
            Paste any raw log on the left and click <strong>Analyze &amp; Add to Graph</strong> to see real-time entity
            extraction, Isolation Forest threat scoring, MITRE ATT&amp;CK tagging, and Neo4j persistence.
          </p>
        )}
      </div>
    </div>
  );
};
