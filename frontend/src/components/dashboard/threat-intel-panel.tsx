"use client";

import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { InfoTooltip } from "@/components/ui";
import { cn } from "@/lib/utils";
import type { Finding, ThreatIntelResult } from "@/types";
import {
  AlertTriangle,
  ChevronDown,
  ChevronRight,
  Globe,
  Link2,
  Network,
  Shield,
  ShieldAlert,
} from "lucide-react";
import { useState } from "react";
import { ProviderCard } from "./provider-card";

interface ThreatIntelPanelProps {
  results: ThreatIntelResult[];
  findings: Finding[];
}

const INDICATOR_ICONS: Record<string, typeof Globe> = {
  domain: Globe,
  url: Link2,
  ip: Network,
  hash: Shield,
};

const INDICATOR_LABELS: Record<string, string> = {
  domain: "Domain",
  url: "URL",
  ip: "IP Address",
  hash: "File Hash",
};

export function ThreatIntelPanel({ results, findings }: ThreatIntelPanelProps) {
  const [expandedGroups, setExpandedGroups] = useState<Set<string>>(new Set());

  const groups = groupByIndicator(results);
  const maliciousCount = results.filter((r) => r.is_malicious).length;
  const providerSet = new Set(results.map((r) => r.source));
  const totalProviders = providerSet.size;

  const toggleGroup = (key: string) => {
    setExpandedGroups((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  };

  if (results.length === 0) return null;

  return (
    <Card className="border-violet-500/20">
      <CardHeader>
        <CardTitle className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <ShieldAlert className="h-4 w-4 text-violet-500" />
            <span>Threat Intelligence</span>
            <InfoTooltip
              content={
                <div className="space-y-1.5">
                  <p>
                    Threat intelligence providers are external security services
                    that check indicators (domains, URLs, IP addresses, file
                    hashes) against their known threat databases.
                  </p>
                  <p>
                    <strong>How it works:</strong> For each indicator found in
                    the email (sender domain, embedded URLs, resolved IPs), the
                    platform queries all configured providers in parallel and
                    aggregates their verdicts.
                  </p>
                  <p>
                    <strong>Interpretation:</strong> If multiple independent
                    providers flag the same indicator as malicious, confidence
                    in the threat is significantly higher.{" "}
                    <span className="text-threat-high">Red/Flagged</span> means
                    the provider identified the indicator as malicious,{" "}
                    <span className="text-threat-safe">green</span> means it was
                    checked and found clean.
                  </p>
                  <p className="text-[10px] text-muted-foreground pt-1">
                    Note: Some providers require API keys. Non-configured
                    providers or those with errors will not appear in results.
                  </p>
                </div>
              }
              side="right"
            />
          </div>
          <div className="flex items-center gap-2">
            {maliciousCount > 0 && (
              <Badge variant="destructive" className="text-[10px]">
                {maliciousCount} flagged
              </Badge>
            )}
            <Badge variant="secondary" className="text-[10px]">
              {totalProviders} providers
            </Badge>
          </div>
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-4">
        {groups.map(({ indicator, indicatorType, entries }) => {
          const flagged = entries.filter((e) => e.is_malicious);
          const key = `${indicatorType}:${indicator}`;
          const isExpanded = expandedGroups.has(key);
          const Icon = INDICATOR_ICONS[indicatorType] ?? Shield;

          return (
            <div key={key} className="rounded-lg border border-border/50">
              <button
                onClick={() => toggleGroup(key)}
                className="flex w-full items-center gap-3 p-3 text-left transition-colors hover:bg-accent/50"
              >
                <Icon
                  className={cn(
                    "h-4 w-4 shrink-0",
                    flagged.length > 0
                      ? "text-threat-high"
                      : "text-muted-foreground",
                  )}
                />
                <div className="flex-1 min-w-0">
                  <div className="flex items-center gap-2">
                    <span className="text-sm font-mono font-medium truncate">
                      {indicator}
                    </span>
                    <Badge variant="outline" className="text-[10px] shrink-0">
                      {INDICATOR_LABELS[indicatorType] ?? indicatorType}
                    </Badge>
                  </div>
                  <p className="mt-0.5 text-xs text-muted-foreground">
                    {flagged.length > 0
                      ? `${flagged.length} of ${entries.length} providers flagged this as malicious`
                      : `${entries.length} providers checked — all clear`}
                  </p>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  {flagged.length > 0 && (
                    <AlertTriangle className="h-3.5 w-3.5 text-threat-high" />
                  )}
                  {isExpanded ? (
                    <ChevronDown className="h-4 w-4 text-muted-foreground" />
                  ) : (
                    <ChevronRight className="h-4 w-4 text-muted-foreground" />
                  )}
                </div>
              </button>

              {isExpanded && (
                <div className="border-t border-border/50 p-3">
                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
                    {entries.map((entry) => (
                      <ProviderCard
                        key={`${entry.source}:${entry.indicator}`}
                        name={entry.source}
                        indicatorType={entry.indicator_type}
                        indicator={entry.indicator}
                        isMalicious={entry.is_malicious}
                        confidence={entry.confidence}
                        severity={entry.severity}
                        responseTimeMs={entry.response_time_ms}
                        normalizedData={entry.normalized_data}
                        error={entry.error}
                      />
                    ))}
                  </div>
                </div>
              )}
            </div>
          );
        })}
      </CardContent>
    </Card>
  );
}

function groupByIndicator(results: ThreatIntelResult[]): Array<{
  indicator: string;
  indicatorType: string;
  entries: ThreatIntelResult[];
}> {
  const map = new Map<
    string,
    { indicator: string; indicatorType: string; entries: ThreatIntelResult[] }
  >();

  for (const r of results) {
    const key = `${r.indicator_type}:${r.indicator}`;
    const existing = map.get(key);
    if (existing) {
      existing.entries.push(r);
    } else {
      map.set(key, {
        indicator: r.indicator,
        indicatorType: r.indicator_type,
        entries: [r],
      });
    }
  }

  return Array.from(map.values());
}
