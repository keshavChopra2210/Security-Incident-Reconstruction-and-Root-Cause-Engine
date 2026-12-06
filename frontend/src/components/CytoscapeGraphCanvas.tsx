import React, { useEffect, useMemo, useRef, useState } from 'react';
import cytoscape, { Core } from 'cytoscape';
import {
  Maximize2,
  Pause,
  Play,
  RotateCcw,
  Search,
} from 'lucide-react';
import {
  GraphEdgeDto,
  GraphNodeDto,
  IncidentAnalysisResponse,
} from '../types/forensic';
import { formatUtcTime, sliceEdgesChronologically } from '../utils/forensicHelpers';

interface CytoscapeGraphCanvasProps {
  nodes: GraphNodeDto[];
  edges: GraphEdgeDto[];
  activeAnalysis: IncidentAnalysisResponse | null;
  selectedNode: GraphNodeDto | null;
  selectedEdge: GraphEdgeDto | null;
  onSelectNode: (node: GraphNodeDto | null) => void;
  onSelectEdge: (edge: GraphEdgeDto | null) => void;
}

type LayoutName = 'breadthfirst' | 'cose';
type TrafficFilter = 'ALL' | 'ATTACKS';

export const CytoscapeGraphCanvas: React.FC<CytoscapeGraphCanvasProps> = ({
  nodes,
  edges,
  activeAnalysis,
  onSelectNode,
  onSelectEdge,
}) => {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const cyRef = useRef<Core | null>(null);

  const [layoutName, setLayoutName] = useState<LayoutName>('breadthfirst');
  const [filter, setFilter] = useState<TrafficFilter>('ALL');
  const [searchQuery, setSearchQuery] = useState('');
  const [playbackCount, setPlaybackCount] = useState<number>(edges.length);
  const [isPlaying, setIsPlaying] = useState<boolean>(false);

  useEffect(() => {
    if (!isPlaying) {
      setPlaybackCount(edges.length);
    }
  }, [edges.length, isPlaying]);

  useEffect(() => {
    if (!isPlaying) return;
    const timer = setInterval(() => {
      setPlaybackCount((prev) => {
        if (prev >= edges.length) {
          setIsPlaying(false);
          return prev;
        }
        return prev + 1;
      });
    }, 650);
    return () => clearInterval(timer);
  }, [isPlaying, edges.length]);

  const visibleEdges = useMemo(() => {
    const sliced = sliceEdgesChronologically(edges, playbackCount);
    return sliced.filter((e) => {
      if (filter === 'ATTACKS' && !e.isAttack) return false;
      if (searchQuery.trim()) {
        const q = searchQuery.toLowerCase();
        return (
          e.source.toLowerCase().includes(q) ||
          e.target.toLowerCase().includes(q) ||
          e.relationship.toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [edges, playbackCount, filter, searchQuery]);

  const highlightedEdgeIds = useMemo(() => {
    const ids = new Set<string>();
    const top = activeAnalysis?.rankedRootCauses?.[0];
    if (top) {
      for (const hop of top.causalChain) {
        ids.add(hop.edgeId);
      }
    }
    return ids;
  }, [activeAnalysis]);

  const patientZeroName = activeAnalysis?.rankedRootCauses?.[0]?.patientZero || null;
  const targetNodeName = activeAnalysis?.targetNode || null;

  const visibleNodes = useMemo(() => {
    const activeIds = new Set<string>();
    visibleEdges.forEach((e) => {
      activeIds.add(e.source);
      activeIds.add(e.target);
    });
    return nodes.filter((n) => activeIds.has(n.id));
  }, [nodes, visibleEdges]);

  const currentPlaybackEdge = useMemo(() => {
    const sorted = sliceEdgesChronologically(edges, playbackCount);
    return sorted.length > 0 ? sorted[sorted.length - 1] : null;
  }, [edges, playbackCount]);

  useEffect(() => {
    if (!containerRef.current) return;

    const elements: cytoscape.ElementDefinition[] = [
      ...visibleNodes.map((n) => {
        const isPz = patientZeroName === n.id;
        const isTarget = targetNodeName === n.id;
        const roleTag = isPz ? 'PATIENT ZERO\n' : isTarget ? 'ALERT TARGET\n' : '';
        return {
          data: {
            id: n.id,
            label: `${roleTag}${n.name}`,
            entityType: n.entityType,
            isPz,
            isTarget,
          },
        };
      }),
      ...visibleEdges.map((e) => ({
        data: {
          id: e.id,
          source: e.source,
          target: e.target,
          label: e.relationship.replace('ATTACK_', '').replace('NORMAL_', ''),
          isAttack: e.isAttack,
          inCausalPath: highlightedEdgeIds.has(e.id),
          dimmed: highlightedEdgeIds.size > 0 && !highlightedEdgeIds.has(e.id),
        },
      })),
    ];

    if (cyRef.current) {
      cyRef.current.destroy();
    }

    const cy = cytoscape({
      container: containerRef.current,
      elements,
      style: [
        {
          selector: 'node',
          style: {
            label: 'data(label)',
            'text-valign': 'bottom',
            'text-halign': 'center',
            'text-margin-y': 7,
            'font-size': 10.5,
            'font-family': 'Inter, sans-serif',
            color: '#e2e8f0',
            'text-wrap': 'wrap',
            'text-max-width': '140px',
            'text-background-color': '#020617',
            'text-background-opacity': 0.85,
            'text-background-padding': '2px',
            width: 34,
            height: 34,
            'background-color': '#1e293b',
            'border-width': 2,
            'border-color': '#64748b',
          },
        },
        {
          selector: 'node[entityType = "INTERNAL_HOST"]',
          style: {
            shape: 'hexagon',
            'background-color': '#0e7490',
            'border-color': '#22d3ee',
          },
        },
        {
          selector: 'node[entityType = "EXTERNAL_IP"]',
          style: {
            shape: 'diamond',
            'background-color': '#9f1239',
            'border-color': '#fb7185',
            width: 38,
            height: 38,
          },
        },
        {
          selector: 'node[entityType = "PROCESS"]',
          style: {
            shape: 'round-rectangle',
            'background-color': '#3730a3',
            'border-color': '#818cf8',
            width: 38,
            height: 28,
          },
        },
        {
          selector: 'node[entityType = "FILE"]',
          style: {
            shape: 'barrel',
            'background-color': '#5b21b6',
            'border-color': '#c084fc',
          },
        },
        {
          selector: 'node[?isTarget]',
          style: {
            'border-color': '#f43f5e',
            'border-width': 4,
            width: 44,
            height: 44,
            color: '#fda4af',
            'font-weight': 'bold',
          },
        },
        {
          selector: 'node[?isPz]',
          style: {
            'background-color': '#dc2626',
            'border-color': '#fbbf24',
            'border-width': 4,
            width: 48,
            height: 48,
            color: '#fde68a',
            'font-weight': 'bold',
          },
        },
        {
          selector: 'edge',
          style: {
            width: 2,
            'line-color': '#475569',
            'target-arrow-color': '#475569',
            'target-arrow-shape': 'triangle',
            'curve-style': 'bezier',
            label: 'data(label)',
            'font-size': 8.5,
            'font-family': 'Inter, sans-serif',
            color: '#94a3b8',
            'text-rotation': 'autorotate',
            'text-background-color': '#020617',
            'text-background-opacity': 0.85,
            'text-background-padding': '2px',
          },
        },
        {
          selector: 'edge[?isAttack]',
          style: {
            width: 2.6,
            'line-color': '#e11d48',
            'target-arrow-color': '#fb7185',
            color: '#fda4af',
          },
        },
        {
          selector: 'edge[?inCausalPath]',
          style: {
            width: 4.2,
            'line-color': '#f59e0b',
            'target-arrow-color': '#fbbf24',
            color: '#fde68a',
            'font-size': 9.5,
            'z-index': 99,
          },
        },
        {
          selector: 'edge[?dimmed]',
          style: {
            opacity: 0.25,
          },
        },
        {
          selector: ':selected',
          style: {
            'border-color': '#38bdf8',
            'border-width': 4,
            'line-color': '#38bdf8',
            'target-arrow-color': '#38bdf8',
          },
        },
      ],
      layout:
        layoutName === 'breadthfirst'
          ? {
              name: 'breadthfirst',
              directed: true,
              spacingFactor: 1.45,
              padding: 32,
            }
          : { name: 'cose', animate: false, padding: 32, nodeRepulsion: () => 9000 },
    });

    cy.on('tap', 'node', (evt) => {
      const id = evt.target.id();
      const found = nodes.find((n) => n.id === id) || null;
      onSelectEdge(null);
      onSelectNode(found);
    });

    cy.on('tap', 'edge', (evt) => {
      const id = evt.target.id();
      const found = edges.find((e) => e.id === id) || null;
      onSelectNode(null);
      onSelectEdge(found);
    });

    cy.on('tap', (evt) => {
      if (evt.target === cy) {
        onSelectNode(null);
        onSelectEdge(null);
      }
    });

    cyRef.current = cy;

    return () => {
      cy.destroy();
      cyRef.current = null;
    };
  }, [
    visibleNodes,
    visibleEdges,
    layoutName,
    patientZeroName,
    targetNodeName,
    highlightedEdgeIds,
    nodes,
    edges,
    onSelectNode,
    onSelectEdge,
  ]);

  return (
    <div className="rounded-xl bg-slate-900/65 border border-slate-800/90 flex flex-col overflow-hidden h-[640px]">
      {/* Minimal Toolbar */}
      <div className="px-4 py-2.5 border-b border-slate-800/80 flex flex-wrap items-center justify-between gap-2 bg-slate-950/40">
        <div className="flex items-center gap-2">
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search IP or process..."
              className="pl-8 pr-3 py-1 bg-slate-900 border border-slate-700/80 rounded-lg text-xs text-slate-200 placeholder:text-slate-500 focus:outline-none focus:border-cyan-500 w-44"
            />
          </div>

          <div className="flex items-center rounded-lg bg-slate-900 border border-slate-800 p-0.5 text-xs">
            <button
              onClick={() => setFilter('ALL')}
              className={`px-2.5 py-1 rounded-md transition cursor-pointer ${
                filter === 'ALL' ? 'bg-cyan-500/20 text-cyan-300 font-medium' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              All Traffic
            </button>
            <button
              onClick={() => setFilter('ATTACKS')}
              className={`px-2.5 py-1 rounded-md transition cursor-pointer ${
                filter === 'ATTACKS' ? 'bg-rose-500/20 text-rose-300 font-medium' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Attacks Only
            </button>
          </div>
        </div>

        <div className="flex items-center gap-2">
          <div className="flex items-center rounded-lg bg-slate-900 border border-slate-800 p-0.5 text-xs">
            <button
              onClick={() => setLayoutName('breadthfirst')}
              className={`px-2.5 py-1 rounded-md transition cursor-pointer ${
                layoutName === 'breadthfirst' ? 'bg-slate-800 text-white font-medium' : 'text-slate-400'
              }`}
            >
              Flow View
            </button>
            <button
              onClick={() => setLayoutName('cose')}
              className={`px-2.5 py-1 rounded-md transition cursor-pointer ${
                layoutName === 'cose' ? 'bg-slate-800 text-white font-medium' : 'text-slate-400'
              }`}
            >
              Cluster View
            </button>
          </div>

          <button
            onClick={() => cyRef.current?.fit(undefined, 32)}
            className="p-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-800 text-slate-300 cursor-pointer"
            title="Fit Graph to Screen"
          >
            <Maximize2 className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>

      {/* Simple Legend */}
      <div className="px-4 py-1.5 border-b border-slate-800/60 bg-slate-950/30 flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-400">
        <div className="flex flex-wrap items-center gap-4">
          <span className="flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rotate-45 bg-rose-700 border border-rose-400 inline-block" />
            External IP
          </span>
          <span className="flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-full bg-cyan-700 border border-cyan-400 inline-block" />
            Internal Host
          </span>
          <span className="flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-sm bg-indigo-700 border border-indigo-400 inline-block" />
            Process / File
          </span>
          <span className="flex items-center gap-1.5 text-amber-300 font-medium">
            <span className="w-4 h-0.5 bg-amber-400 inline-block" />
            Root-Cause Attack Path
          </span>
        </div>
        <span className="text-slate-500">Click any node or arrow to inspect</span>
      </div>

      {/* Cytoscape Canvas */}
      <div className="relative flex-1 cyber-grid bg-slate-950/75">
        <div ref={containerRef} className="w-full h-full" />
        {visibleEdges.length === 0 && (
          <div className="absolute inset-0 flex items-center justify-center pointer-events-none">
            <p className="text-sm text-slate-400 bg-slate-900/90 px-4 py-2 rounded-lg border border-slate-800">
              No events to display. Click &ldquo;Load Attack Demo&rdquo; in the top bar.
            </p>
          </div>
        )}
      </div>

      {/* Clean Temporal Playback Bar */}
      <div className="px-4 py-3 border-t border-slate-800/80 bg-slate-950/80 flex flex-col gap-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <button
              onClick={() => {
                if (playbackCount >= edges.length) setPlaybackCount(1);
                setIsPlaying(!isPlaying);
              }}
              disabled={edges.length === 0}
              className="flex items-center gap-1.5 px-3 py-1 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-medium disabled:opacity-40 cursor-pointer"
            >
              {isPlaying ? <Pause className="w-3.5 h-3.5" /> : <Play className="w-3.5 h-3.5" />}
              <span>{isPlaying ? 'Pause' : 'Play Timeline'}</span>
            </button>

            <button
              onClick={() => {
                setIsPlaying(false);
                setPlaybackCount(edges.length);
              }}
              className="p-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-800 text-slate-300 cursor-pointer"
              title="Show all events"
            >
              <RotateCcw className="w-3.5 h-3.5" />
            </button>

            <span className="text-xs font-mono text-slate-300 ml-1">
              Step {playbackCount} / {edges.length}
            </span>
          </div>

          {currentPlaybackEdge && (
            <div className="text-[11px] font-mono text-slate-400 truncate max-w-md">
              <span className="text-cyan-400">{formatUtcTime(currentPlaybackEdge.timestamp)}</span>
              {' · '}
              <span className="text-slate-200">
                {currentPlaybackEdge.source} → {currentPlaybackEdge.target}
              </span>
            </div>
          )}
        </div>

        <input
          type="range"
          min={edges.length === 0 ? 0 : 1}
          max={Math.max(1, edges.length)}
          value={edges.length === 0 ? 0 : playbackCount}
          onChange={(e) => {
            setIsPlaying(false);
            setPlaybackCount(Number(e.target.value));
          }}
          className="w-full accent-cyan-500 cursor-pointer h-1.5 bg-slate-800 rounded-lg"
        />
      </div>
    </div>
  );
};
