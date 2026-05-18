"use client";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { InfoTooltip } from "@/components/ui";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { getFindingTypeLabel } from "@/lib/utils";
import { api } from "@/lib/api";
import type { Finding } from "@/types";
import {
  AlertCircle,
  AlertTriangle,
  ChevronDown,
  ChevronRight,
  Info,
  ShieldAlert,
  ThumbsDown,
  ThumbsUp,
} from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { toast } from "sonner";

interface FindingsListProps {
  findings: Finding[];
}

const severityConfig = {
  critical: {
    icon: ShieldAlert,
    color: "text-threat-critical",
    bg: "risk-critical-bg",
    tooltip:
      "Critical severity findings represent confirmed malicious activity with strong evidence. These include verified malware detections, known malicious IPs/domains from threat intelligence, DMARC failures with reject policies, and other indicators with high confidence scores (>70%). Immediate investigation and remediation is recommended.",
  },
  high: {
    icon: AlertTriangle,
    color: "text-threat-high",
    bg: "risk-high-bg",
    tooltip:
      "High severity findings are strong indicators of phishing or malicious intent. These include SPF/DKIM authentication failures, homoglyph/punycode attacks, typosquatted domains, suspicious file attachments, and indicators reported by at least one threat intelligence provider. Prompt review is advised.",
  },
  medium: {
    icon: AlertCircle,
    color: "text-threat-medium",
    bg: "risk-medium-bg",
    tooltip:
      "Medium severity findings indicate suspicious signals that warrant attention when combined with other findings. These may include missing authentication records (SPF/DKIM/DMARC), suspicious TLDs, encoded redirects, or sender domain age anomalies. Investigate further if multiple medium findings are present.",
  },
  low: {
    icon: Info,
    color: "text-threat-low",
    bg: "risk-low-bg",
    tooltip:
      "Low severity findings are minor anomalies that are generally not malicious on their own. These include shortened URLs, HTML content in emails, or date inconsistencies. They are informational and typically do not require action unless combined with other suspicious signals.",
  },
  info: {
    icon: Info,
    color: "text-muted-foreground",
    bg: "bg-secondary",
    tooltip:
      "Informational findings are neutral observations that provide context about the email. These include positive authentication results (SPF/DKIM/DMARC passes), known trusted senders, or standard email characteristics. No action is needed for informational findings.",
  },
};

export function FindingsList({ findings }: FindingsListProps) {
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [feedbackMap, setFeedbackMap] = useState<Map<string, boolean>>(
    new Map(),
  );
  const [submitting, setSubmitting] = useState<Set<string>>(new Set());

  useEffect(() => {
    const map = new Map<string, boolean>();
    for (const f of findings) {
      if (f.feedback) map.set(f.id, f.feedback.is_positive);
    }
    setFeedbackMap(map);
  }, [findings]);

  const handleFeedback = useCallback(
    async (findingId: string, isPositive: boolean) => {
      const current = feedbackMap.get(findingId);
      if (current === isPositive) return;

      setSubmitting((prev) => new Set(prev).add(findingId));
      setFeedbackMap((prev) => {
        const next = new Map(prev);
        next.set(findingId, isPositive);
        return next;
      });

      try {
        const res = await api.submitFindingFeedback(findingId, isPositive);
        if (!res.success) {
          setFeedbackMap((prev) => {
            const next = new Map(prev);
            if (current === undefined) next.delete(findingId);
            else next.set(findingId, current);
            return next;
          });
          toast.error(res.error ?? "Failed to submit feedback");
        }
      } catch {
        setFeedbackMap((prev) => {
          const next = new Map(prev);
          if (current === undefined) next.delete(findingId);
          else next.set(findingId, current);
          return next;
        });
        toast.error("Failed to submit feedback");
      } finally {
        setSubmitting((prev) => {
          const next = new Set(prev);
          next.delete(findingId);
          return next;
        });
      }
    },
    [feedbackMap],
  );

  const sorted = [...findings].sort((a, b) => {
    const order = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
    return (order[a.severity] ?? 5) - (order[b.severity] ?? 5);
  });

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center justify-between">
          <div className="flex items-center gap-1.5">
            <span>Findings</span>
            <InfoTooltip
              content={
                <div className="space-y-1.5">
                  <p>
                    Security findings are specific anomalies or threats detected
                    by our analysis engines. Each finding includes:
                  </p>
                  <ul className="list-disc pl-3 space-y-0.5">
                    <li>
                      <strong>Severity</strong> — How critical the finding is
                    </li>
                    <li>
                      <strong>Category</strong> — Which analysis engine detected
                      it (header, URL, DNS, sender, attachment, threat intel)
                    </li>
                    <li>
                      <strong>Score impact</strong> — How much it contributed to
                      the overall risk score
                    </li>
                    <li>
                      <strong>Recommendation</strong> — Suggested action to
                      address the finding
                    </li>
                  </ul>
                </div>
              }
              side="right"
            />
          </div>
          <Badge variant="secondary">{findings.length} issues</Badge>
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-2">
        {sorted.length === 0 && (
          <p className="py-8 text-center text-sm text-muted-foreground">
            No findings detected
          </p>
        )}
        {sorted.map((finding) => {
          const config =
            severityConfig[finding.severity as keyof typeof severityConfig] ??
            severityConfig.info;
          const Icon = config.icon;
          const isExpanded = expandedId === finding.id;

          return (
            <div
              key={finding.id}
              className="group rounded-lg border border-border/50 transition-all duration-200 hover:border-border"
            >
              <button
                onClick={() => setExpandedId(isExpanded ? null : finding.id)}
                className="flex w-full items-start gap-3 p-3 text-left"
              >
                <div className="relative">
                  <Icon className={`mt-0.5 h-4 w-4 shrink-0 ${config.color}`} />
                  <InfoTooltip
                    content={config.tooltip}
                    side="left"
                    className="absolute -top-1 -right-1 h-2.5 w-2.5 opacity-0 group-hover:opacity-100 transition-opacity"
                  />
                </div>
                <div className="flex-1 min-w-0">
                  <div className="flex items-center gap-2">
                    <span className="text-sm font-medium">{finding.title}</span>
                    <Badge
                      variant={finding.severity as never}
                      className="text-[10px]"
                    >
                      {finding.severity}
                    </Badge>
                  </div>
                  <p className="mt-0.5 text-xs text-muted-foreground">
                    {getFindingTypeLabel(finding.finding_type)}
                  </p>
                </div>
                <div className="flex items-center gap-0.5 shrink-0">
                  <Button
                    variant="ghost"
                    size="icon"
                    className={`h-7 w-7 ${
                      feedbackMap.get(finding.id) === true
                        ? "text-green-500"
                        : "text-muted-foreground opacity-0 group-hover:opacity-100"
                    }`}
                    disabled={submitting.has(finding.id)}
                    onClick={(e) => {
                      e.stopPropagation();
                      handleFeedback(finding.id, true);
                    }}
                    title="Accurate — this finding is correct"
                  >
                    <ThumbsUp
                      className={`h-3.5 w-3.5 ${
                        feedbackMap.get(finding.id) === true
                          ? "fill-current"
                          : ""
                      }`}
                    />
                  </Button>
                  <Button
                    variant="ghost"
                    size="icon"
                    className={`h-7 w-7 ${
                      feedbackMap.get(finding.id) === false
                        ? "text-red-500"
                        : "text-muted-foreground opacity-0 group-hover:opacity-100"
                    }`}
                    disabled={submitting.has(finding.id)}
                    onClick={(e) => {
                      e.stopPropagation();
                      handleFeedback(finding.id, false);
                    }}
                    title="Inaccurate — this finding seems wrong"
                  >
                    <ThumbsDown
                      className={`h-3.5 w-3.5 ${
                        feedbackMap.get(finding.id) === false
                          ? "fill-current"
                          : ""
                      }`}
                    />
                  </Button>
                  {isExpanded ? (
                    <ChevronDown className="h-4 w-4 text-muted-foreground" />
                  ) : (
                    <ChevronRight className="h-4 w-4 text-muted-foreground" />
                  )}
                </div>
              </button>

              {isExpanded && (
                <div className="border-t border-border/50 px-3 pb-3 pt-2 space-y-2">
                  {finding.description && (
                    <p className="text-sm text-muted-foreground">
                      {finding.description}
                    </p>
                  )}
                  {finding.detail && (
                    <div className="rounded-md bg-secondary/50 p-2">
                      <pre className="text-xs text-muted-foreground overflow-auto max-h-32">
                        {JSON.stringify(finding.detail, null, 2)}
                      </pre>
                    </div>
                  )}
                  {finding.recommendation && (
                    <div className="rounded-md bg-primary/5 border border-primary/10 p-2">
                      <p className="text-xs font-medium text-primary">
                        Recommendation
                      </p>
                      <p className="text-xs text-muted-foreground mt-1">
                        {finding.recommendation}
                      </p>
                    </div>
                  )}
                </div>
              )}
            </div>
          );
        })}
      </CardContent>
    </Card>
  );
}
