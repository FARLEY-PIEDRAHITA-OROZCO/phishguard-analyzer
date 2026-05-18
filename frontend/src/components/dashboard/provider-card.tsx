"use client";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Progress } from "@/components/ui/progress";
import { cn } from "@/lib/utils";
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Clock,
  ExternalLink,
  Shield,
  XCircle,
} from "lucide-react";
import React, { useState } from "react";

const PROVIDER_CONFIG: Record<
  string,
  { label: string; color: string; bg: string; border: string }
> = {
  virustotal: {
    label: "VirusTotal",
    color: "text-orange-500",
    bg: "bg-orange-500/10",
    border: "border-orange-500/30",
  },
  abuseipdb: {
    label: "AbuseIPDB",
    color: "text-red-500",
    bg: "bg-red-500/10",
    border: "border-red-500/30",
  },
  alienvault_otx: {
    label: "AlienVault OTX",
    color: "text-blue-500",
    bg: "bg-blue-500/10",
    border: "border-blue-500/30",
  },
  spamhaus: {
    label: "Spamhaus",
    color: "text-purple-500",
    bg: "bg-purple-500/10",
    border: "border-purple-500/30",
  },
  google_safebrowsing: {
    label: "Google Safe Browsing",
    color: "text-emerald-500",
    bg: "bg-emerald-500/10",
    border: "border-emerald-500/30",
  },
  phishtank: {
    label: "Phishtank",
    color: "text-cyan-500",
    bg: "bg-cyan-500/10",
    border: "border-cyan-500/30",
  },
  urlscan: {
    label: "URLScan.io",
    color: "text-yellow-500",
    bg: "bg-yellow-500/10",
    border: "border-yellow-500/30",
  },
};

function getProviderUrl(
  name: string,
  indicatorType: string,
  indicator: string,
  normalizedData: Record<string, unknown> | null,
): string | null {
  const encoded = encodeURIComponent(indicator);
  switch (name) {
    case "virustotal": {
      const typeMap: Record<string, string> = {
        domain: "domain",
        ip: "ip-address",
        url: "url",
        hash: "file",
      };
      const vtType = typeMap[indicatorType];
      return vtType
        ? `https://www.virustotal.com/gui/${vtType}/${encoded}`
        : null;
    }
    case "abuseipdb":
      return indicatorType === "ip"
        ? `https://www.abuseipdb.com/check/${indicator}`
        : null;
    case "alienvault_otx": {
      const typeMap: Record<string, string> = {
        domain: "domain",
        ip: "IPv4",
        url: "url",
        hash: "file",
      };
      const otxType = typeMap[indicatorType];
      return otxType
        ? `https://otx.alienvault.com/indicator/${otxType}/${encoded}`
        : null;
    }
    case "spamhaus":
      return "https://check.spamhaus.org/";
    case "google_safebrowsing":
      return indicatorType === "url"
        ? `https://transparencyreport.google.com/safe-browsing/search?url=${encoded}`
        : null;
    case "phishtank": {
      if (normalizedData?.phish_detail_url) {
        return normalizedData.phish_detail_url as string;
      }
      return null;
    }
    case "urlscan": {
      if (normalizedData?.url) {
        return `https://urlscan.io/search/#${encoded}`;
      }
      return `https://urlscan.io/search/#${encoded}`;
    }
    default:
      return null;
  }
}

interface ProviderCardProps {
  name: string;
  indicatorType: string;
  indicator: string;
  isMalicious: boolean;
  confidence: number | null;
  severity: string | null;
  responseTimeMs: number | null;
  normalizedData: Record<string, unknown> | null;
  error: string | null;
}

export function ProviderCard({
  name,
  indicatorType,
  indicator,
  isMalicious,
  confidence,
  severity,
  responseTimeMs,
  normalizedData,
  error,
}: ProviderCardProps) {
  const [expanded, setExpanded] = useState(false);
  const config = PROVIDER_CONFIG[name] ?? {
    label: name,
    color: "text-muted-foreground",
    bg: "bg-secondary",
    border: "border-border/50",
  };

  const hasError = !!error && !isMalicious;
  const StatusIcon = hasError
    ? XCircle
    : isMalicious
      ? AlertTriangle
      : CheckCircle2;
  const statusColor = hasError
    ? "text-muted-foreground"
    : isMalicious
      ? "text-threat-high"
      : "text-threat-safe";
  const statusLabel = hasError ? "Error" : isMalicious ? "Flagged" : "Clean";

  const severityVariant =
    (
      {
        critical: "critical",
        high: "high",
        medium: "medium",
        low: "low",
      } as Record<
        string,
        | "critical"
        | "high"
        | "medium"
        | "low"
        | "safe"
        | "secondary"
        | "destructive"
        | "outline"
      >
    )[severity ?? ""] ?? "outline";

  const verifyUrl = getProviderUrl(
    name,
    indicatorType,
    indicator,
    normalizedData,
  );

  return (
    <div
      className={cn(
        "rounded-lg border p-3 transition-all duration-200 hover:border-border",
        isMalicious ? config.border : "border-border/50",
        config.bg,
      )}
    >
      <div className="flex items-start justify-between">
        <div className="flex items-center gap-2">
          <div className={cn("rounded-full p-1.5", config.bg)}>
            <Shield className={cn("h-3.5 w-3.5", config.color)} />
          </div>
          <div>
            <p className="text-xs font-semibold">{config.label}</p>
            <div className="mt-0.5 flex items-center gap-1">
              {React.createElement(StatusIcon, {
                className: cn("h-3 w-3", statusColor),
              })}
              <span className={cn("text-[10px] font-medium", statusColor)}>
                {statusLabel}
              </span>
            </div>
          </div>
        </div>

        <div className="flex items-center gap-2">
          {confidence !== null && (
            <span
              className={cn(
                "text-xs font-mono font-medium",
                isMalicious ? "text-threat-high" : "text-muted-foreground",
              )}
            >
              {(confidence * 100).toFixed(0)}%
            </span>
          )}
          {responseTimeMs !== null && (
            <span className="flex items-center gap-0.5 text-[10px] text-muted-foreground">
              <Clock className="h-2.5 w-2.5" />
              {responseTimeMs}ms
            </span>
          )}
        </div>
      </div>

      {confidence !== null && (
        <div className="mt-2">
          <Progress
            value={confidence * 100}
            variant={isMalicious ? "risk" : "default"}
            className="h-1"
          />
        </div>
      )}

      {severity && isMalicious && (
        <div className="mt-2">
          <Badge variant={severityVariant} className="text-[10px]">
            {severity}
          </Badge>
        </div>
      )}

      {hasError && error && (
        <p className="mt-2 truncate text-[10px] text-muted-foreground">
          {error}
        </p>
      )}

      <div className="mt-2 flex items-center gap-2">
        {verifyUrl && (
          <a
            href={verifyUrl}
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex items-center gap-1 text-[10px] text-primary transition-colors hover:text-primary/80"
          >
            <ExternalLink className="h-3 w-3" />
            Verify on {config.label}
          </a>
        )}

        {normalizedData && Object.keys(normalizedData).length > 0 && (
          <button
            onClick={() => setExpanded(!expanded)}
            className="inline-flex items-center gap-1 text-[10px] text-muted-foreground transition-colors hover:text-foreground"
          >
            {expanded ? (
              <ChevronDown className="h-3 w-3" />
            ) : (
              <ChevronRight className="h-3 w-3" />
            )}
            Details
          </button>
        )}
      </div>

      {expanded && normalizedData && Object.keys(normalizedData).length > 0 && (
        <div className="mt-1 rounded-md bg-background/50 p-2">
          <pre className="max-h-24 overflow-auto text-[10px] leading-relaxed text-muted-foreground">
            {JSON.stringify(normalizedData, null, 2)}
          </pre>
        </div>
      )}
    </div>
  );
}
