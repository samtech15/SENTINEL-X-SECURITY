import React, { useEffect, useMemo, useState } from 'react';
import { geoNaturalEarth1, geoPath } from 'd3-geo';
import { feature } from 'topojson-client';
import worldAtlas from 'world-atlas/countries-110m.json';
import { Globe, Info, RefreshCw, RotateCcw, ZoomIn, ZoomOut } from 'lucide-react';
import type { TranslationBundle } from '../locales/translations';
import { apiFetchRadarIndicators } from '../services/apiClient';
import type { GeoPrecision, RadarFeedHealth, ThreatCategory, ThreatRadarIndicator } from '../types/security';

interface ThreatRadarViewProps {
  t: TranslationBundle;
}

const CATEGORY_OPTIONS: Array<{ id: 'all' | ThreatCategory; label: string }> = [
  { id: 'all', label: 'All Categories' },
  { id: 'phishing', label: 'Phishing' },
  { id: 'malware', label: 'Malware URLs' },
  { id: 'malicious_ip', label: 'Malicious IP' },
  { id: 'botnet', label: 'Botnet' },
  { id: 'ransomware', label: 'Ransomware' },
  { id: 'command_and_control', label: 'C2 Indicators' },
];

const PRECISION_LABEL: Record<GeoPrecision, string> = {
  SOURCE_REPORTED: 'Source-Reported Country',
  IP_GEOLOCATION_ESTIMATE: 'IP Geolocation Estimate (Not Attacker Attribution)',
  DOMAIN_REGISTRATION: 'Domain Registration Jurisdiction',
  UNKNOWN_ORIGIN: 'Unknown Geographic Origin',
};

export const ThreatRadarView: React.FC<ThreatRadarViewProps> = ({ t }) => {
  const [indicators, setIndicators] = useState<ThreatRadarIndicator[]>([]);
  const [sources, setSources] = useState<string[]>(['URLhaus (abuse.ch)']);
  const [fetchedAt, setFetchedAt] = useState<string | null>(null);
  const [dataFreshness, setDataFreshness] = useState<'live' | 'cached'>('live');
  const [deduplicatedCount, setDeduplicatedCount] = useState<number>(0);
  const [feedHealth, setFeedHealth] = useState<RadarFeedHealth[]>([]);
  const [unavailableReason, setUnavailableReason] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [categoryFilter, setCategoryFilter] = useState<'all' | ThreatCategory>('all');
  const [selectedCountry, setSelectedCountry] = useState<string | null>(null);
  const [zoom, setZoom] = useState(1);
  const [pan, setPan] = useState<{ x: number; y: number }>({ x: 0, y: 0 });

  const loadFeed = async () => {
    setLoading(true);
    try {
      const data = await apiFetchRadarIndicators();
      setIndicators(data.indicators);
      setSources(data.sourceAttribution);
      setFetchedAt(data.fetchedAt);
      setDataFreshness(data.dataFreshness ?? 'live');
      setDeduplicatedCount(data.deduplicatedCount ?? 0);
      setFeedHealth(data.feedHealth ?? []);
      setUnavailableReason(data.unavailableReason ?? null);
    } catch (err) {
      setIndicators([]);
      setUnavailableReason(
        err instanceof Error
          ? `Unable to reach threat feed (${err.message}). No synthetic markers generated.`
          : 'Unable to reach threat feed.'
      );
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadFeed();
  }, []);

  const worldGeo = useMemo(() => {
    const topo = worldAtlas as unknown as Parameters<typeof feature>[0];
    const obj = (worldAtlas as unknown as { objects: { countries: Parameters<typeof feature>[1] } }).objects.countries;
    return feature(topo, obj);
  }, []);

  const projection = useMemo(
    () => geoNaturalEarth1().scale(175).translate([480, 250]),
    []
  );
  const pathGenerator = useMemo(() => geoPath(projection), [projection]);

  const filteredIndicators = useMemo(
    () =>
      indicators.filter(
        (ind) =>
          (categoryFilter === 'all' || ind.category === categoryFilter) &&
          (!selectedCountry || ind.countryName === selectedCountry)
      ),
    [indicators, categoryFilter, selectedCountry]
  );

  // Cluster markers by country / coordinate
  const clusters = useMemo(() => {
    const map = new Map<
      string,
      {
        countryName: string;
        countryCode: string | null;
        coordinates: [number, number];
        geoPrecision: GeoPrecision;
        items: ThreatRadarIndicator[];
      }
    >();

    for (const item of filteredIndicators) {
      if (!item.coordinates) continue;
      const key = item.countryCode || item.countryName;
      const existing = map.get(key);
      if (existing) {
        existing.items.push(item);
      } else {
        map.set(key, {
          countryName: item.countryName,
          countryCode: item.countryCode,
          coordinates: item.coordinates,
          geoPrecision: item.geoPrecision,
          items: [item],
        });
      }
    }
    return Array.from(map.values());
  }, [filteredIndicators]);

  const unmappedCount = filteredIndicators.filter((i) => !i.coordinates).length;

  return (
    <div className="space-y-6">
      {/* Filter & Attribution Bar */}
      <div className="rounded-xl border border-slate-200 dark:border-[#8CA1BC]/16 bg-white dark:bg-[#101B2B] p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="flex flex-wrap items-center gap-1.5">
          {CATEGORY_OPTIONS.map((opt) => (
            <button
              key={opt.id}
              type="button"
              onClick={() => setCategoryFilter(opt.id)}
              className={`px-3 py-1.5 rounded-lg text-xs font-medium transition-colors whitespace-nowrap ${
                categoryFilter === opt.id
                  ? 'bg-[#0099C7] dark:bg-[#20CFFF] text-white dark:text-[#080E18]'
                  : 'bg-slate-100 dark:bg-[#15243A] text-slate-600 dark:text-[#8CA1BC] hover:text-slate-900 dark:hover:text-[#F2F6FC]'
              }`}
            >
              {opt.label}
            </button>
          ))}
        </div>

        <div className="flex items-center gap-3 text-xs">
          {selectedCountry && (
            <button
              type="button"
              onClick={() => setSelectedCountry(null)}
              className="text-[#0099C7] dark:text-[#20CFFF] hover:underline font-medium"
            >
              Clear country filter ({selectedCountry})
            </button>
          )}
          <button
            type="button"
            onClick={loadFeed}
            disabled={loading}
            className="px-3 py-1.5 rounded-lg border border-slate-300 dark:border-[#8CA1BC]/25 text-slate-700 dark:text-[#F2F6FC] hover:border-[#20CFFF] inline-flex items-center gap-1.5 whitespace-nowrap"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            <span>{loading ? 'Refreshing...' : 'Refresh Public Feed'}</span>
          </button>
        </div>
      </div>

      {/* Feed Health, Live vs Cached Freshness & Deduplication Telemetry */}
      {feedHealth.length > 0 && (
        <div className="rounded-xl border border-slate-200 dark:border-[#8CA1BC]/16 bg-white dark:bg-[#101B2B] px-5 py-3.5 flex flex-wrap items-center justify-between gap-3 text-xs">
          <div className="flex flex-wrap items-center gap-3">
            <span
              className={`font-mono font-semibold ${
                dataFreshness === 'live'
                  ? 'text-[#15996C] dark:text-[#23D69A]'
                  : 'text-[#C87B12] dark:text-[#FFB547]'
              }`}
            >
              Mode: {dataFreshness === 'live' ? 'LIVE FEED' : 'CACHED SNAPSHOT'}
            </span>
            {deduplicatedCount > 0 && (
              <span className="font-mono text-slate-500 dark:text-[#8CA1BC] tabular-nums">
                · {deduplicatedCount} duplicate(s) merged
              </span>
            )}
          </div>
          <div className="flex flex-wrap items-center gap-3">
            {feedHealth.map((fh) => (
              <span
                key={fh.name}
                title={fh.note || fh.name}
                className="font-mono text-[11px] text-slate-600 dark:text-[#8CA1BC]"
              >
                {fh.name}:{' '}
                <strong
                  className={
                    fh.status === 'live'
                      ? 'text-[#15996C] dark:text-[#23D69A]'
                      : fh.status === 'cached'
                        ? 'text-[#C87B12] dark:text-[#FFB547]'
                        : 'text-[#D92D47] dark:text-[#FF4D65]'
                  }
                >
                  {fh.status}
                </strong>{' '}
                ({fh.indicatorCount})
              </span>
            ))}
          </div>
        </div>
      )}

      {/* Interactive World Map */}
      <div className="rounded-xl border border-slate-200 dark:border-[#8CA1BC]/16 bg-[#080E18] overflow-hidden relative">
        <div className="flex items-center justify-between px-5 py-3 border-b border-[#8CA1BC]/15 bg-[#101B2B] text-xs text-[#8CA1BC]">
          <div className="flex items-center gap-2 flex-wrap">
            <Globe className="w-4 h-4 text-[#20CFFF]" />
            <span className="font-medium text-[#F2F6FC]">Global Public Threat Indicator Map</span>
            <span aria-hidden="true">·</span>
            <span>Sources: {sources.join(', ')}</span>
            {fetchedAt && (
              <>
                <span aria-hidden="true">·</span>
                <span className="font-mono tabular-nums">
                  Updated {new Date(fetchedAt).toLocaleTimeString()}
                </span>
              </>
            )}
          </div>

          <div className="flex items-center gap-1.5">
            <button
              type="button"
              onClick={() => setZoom((z) => Math.min(3.5, Number((z + 0.35).toFixed(2))))}
              className="p-1.5 rounded bg-[#15243A] text-[#F2F6FC] hover:text-[#20CFFF]"
              aria-label="Zoom in map"
            >
              <ZoomIn className="w-3.5 h-3.5" />
            </button>
            <button
              type="button"
              onClick={() => setZoom((z) => Math.max(1, Number((z - 0.35).toFixed(2))))}
              className="p-1.5 rounded bg-[#15243A] text-[#F2F6FC] hover:text-[#20CFFF]"
              aria-label="Zoom out map"
            >
              <ZoomOut className="w-3.5 h-3.5" />
            </button>
            <button
              type="button"
              onClick={() => {
                setZoom(1);
                setPan({ x: 0, y: 0 });
              }}
              className="p-1.5 rounded bg-[#15243A] text-[#F2F6FC] hover:text-[#20CFFF]"
              aria-label="Reset map view"
            >
              <RotateCcw className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>

        <div className="relative w-full aspect-[16/8] min-h-[340px] overflow-hidden bg-[#080E18]">
          <svg
            viewBox="0 0 960 480"
            className="w-full h-full select-none"
            role="img"
            aria-label="Global Cyber Threat Intelligence Vector Map"
          >
            <g transform={`translate(${480 * (1 - zoom) + pan.x}, ${240 * (1 - zoom) + pan.y}) scale(${zoom})`}>
              {/* Landmass Polygons */}
              {(worldGeo as unknown as { features: Array<GeoJSON.Feature> }).features.map((feat, i) => (
                <path
                  key={feat.id ?? i}
                  d={pathGenerator(feat) ?? ''}
                  fill="#15243A"
                  stroke="#8CA1BC"
                  strokeOpacity={0.22}
                  strokeWidth={0.6 / zoom}
                />
              ))}

              {/* Real Feed Clusters */}
              {clusters.map((cluster) => {
                const projected = projection(cluster.coordinates);
                if (!projected) return null;
                const [cx, cy] = projected;
                const radius = Math.min(18, 5 + cluster.items.length * 1.4) / Math.sqrt(zoom);
                const isSelected = selectedCountry === cluster.countryName;
                return (
                  <g
                    key={cluster.countryName}
                    className="cursor-pointer"
                    onClick={() =>
                      setSelectedCountry(isSelected ? null : cluster.countryName)
                    }
                  >
                    <circle
                      cx={cx}
                      cy={cy}
                      r={radius * 1.6}
                      fill="#D4AF37"
                      fillOpacity={0.16}
                    />
                    <circle
                      cx={cx}
                      cy={cy}
                      r={radius}
                      fill={isSelected ? '#D4AF37' : '#20CFFF'}
                      fillOpacity={0.85}
                      stroke="#080E18"
                      strokeWidth={1.2 / zoom}
                    />
                    <text
                      x={cx}
                      y={cy + 3 / zoom}
                      textAnchor="middle"
                      fontSize={9 / Math.sqrt(zoom)}
                      fontFamily="JetBrains Mono, monospace"
                      fontWeight="600"
                      fill="#080E18"
                    >
                      {cluster.items.length}
                    </text>
                  </g>
                );
              })}
            </g>
          </svg>

          {unavailableReason && indicators.length === 0 && !loading && (
            <div className="absolute inset-0 flex items-center justify-center p-6 bg-[#080E18]/75">
              <div className="max-w-lg rounded-xl border border-[#8CA1BC]/25 bg-[#101B2B] p-6 text-center space-y-2">
                <Info className="w-6 h-6 mx-auto text-[#FFB547]" />
                <div className="text-sm font-semibold text-[#F2F6FC]">
                  Live Public Feed Currently Unavailable
                </div>
                <p className="text-xs text-[#8CA1BC]">{unavailableReason}</p>
              </div>
            </div>
          )}
        </div>

        {/* Integrity Legend */}
        <div className="px-5 py-3 border-t border-[#8CA1BC]/15 bg-[#101B2B] flex flex-wrap items-center justify-between gap-3 text-[11px] text-[#8CA1BC]">
          <div className="flex flex-wrap items-center gap-4">
            <span>Precision: {PRECISION_LABEL.SOURCE_REPORTED}</span>
            <span aria-hidden="true">·</span>
            <span>IP geolocation is an infrastructure estimate, never physical attacker attribution.</span>
          </div>
          <span className="font-mono tabular-nums text-[#F2F6FC]">
            Mapped: {filteredIndicators.length - unmappedCount} · Unmapped/Unknown Origin: {unmappedCount}
          </span>
        </div>
      </div>

      {/* Indicator Feed Table */}
      <div className="rounded-xl border border-slate-200 dark:border-[#8CA1BC]/16 bg-white dark:bg-[#101B2B] overflow-hidden">
        <div className="flex items-center justify-between px-6 py-4 border-b border-slate-200 dark:border-[#8CA1BC]/15">
          <h3 className="font-display text-base font-semibold text-slate-900 dark:text-[#F2F6FC]">
            Verified Public Threat Indicators ({filteredIndicators.length})
          </h3>
          <span className="text-xs text-slate-500 dark:text-[#8CA1BC]">
            Zero personal browsing history transmitted
          </span>
        </div>

        {filteredIndicators.length === 0 ? (
          <div className="p-8 text-center text-xs text-slate-500 dark:text-[#8CA1BC]">
            {loading ? 'Fetching public threat intelligence...' : t.common.emptyStateTitle}
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs border-collapse">
              <thead>
                <tr className="border-b border-slate-200 dark:border-[#8CA1BC]/12 text-slate-500 dark:text-[#8CA1BC]">
                  <th className="py-3 px-6 font-medium">Indicator / Host</th>
                  <th className="py-3 px-4 font-medium">Category</th>
                  <th className="py-3 px-4 font-medium">Origin & Geo Precision</th>
                  <th className="py-3 px-4 font-medium">Source</th>
                  <th className="py-3 px-4 font-medium text-right">Confidence</th>
                  <th className="py-3 px-6 font-medium text-right">Freshness</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-[#8CA1BC]/10">
                {filteredIndicators.slice(0, 25).map((item) => (
                  <tr key={item.id} className="hover:bg-slate-50 dark:hover:bg-[#15243A]/60">
                    <td className="py-3 px-6 font-mono text-slate-900 dark:text-[#F2F6FC] max-w-[240px] truncate">
                      {item.indicator}
                    </td>
                    <td className="py-3 px-4 text-slate-700 dark:text-[#F2F6FC]">
                      {item.category.replace(/_/g, ' ')}
                    </td>
                    <td className="py-3 px-4 text-slate-600 dark:text-[#8CA1BC]">
                      {item.countryName} · {PRECISION_LABEL[item.geoPrecision]}
                    </td>
                    <td className="py-3 px-4 text-slate-500 dark:text-[#8CA1BC]">{item.source}</td>
                    <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-800 dark:text-[#F2F6FC]">
                      {item.confidence}%
                    </td>
                    <td className="py-3 px-6 text-right font-mono tabular-nums text-slate-500 dark:text-[#8CA1BC]">
                      {item.freshnessMinutes}m ago
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};
