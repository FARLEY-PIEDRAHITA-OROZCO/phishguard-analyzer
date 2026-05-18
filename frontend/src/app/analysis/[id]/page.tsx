"use client";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { InfoTooltip } from "@/components/ui";
import { Skeleton } from "@/components/ui/skeleton";
import {
  DNSPanel,
  FindingsList,
  QuickStats,
  RemediationPlan,
  RiskScoreCard,
  ThreatIntelPanel,
  URLList,
} from "@/components/dashboard";
import { useAnalysis } from "@/hooks/useAnalysis";
import { api } from "@/lib/api";
import {
  formatDate,
  formatDuration,
  getSenderEmailFromFindings,
} from "@/lib/utils";
import {
  ArrowLeft,
  Ban,
  Download,
  FileText,
  RefreshCw,
  UserCheck,
  UserPlus,
} from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";
import Link from "next/link";

export default function AnalysisDetailPage({
  params,
}: {
  params: { id: string };
}) {
  const { id } = params;
  const { analysis, isLoading, error, refetch } = useAnalysis(id);

  if (isLoading) {
    return (
      <div className="space-y-6">
        <Skeleton className="h-8 w-48" />
        <div className="grid gap-6 md:grid-cols-2">
          <Skeleton className="h-48" />
          <Skeleton className="h-48" />
        </div>
        <Skeleton className="h-64" />
      </div>
    );
  }

  if (error || !analysis) {
    return (
      <div className="flex flex-col items-center justify-center py-20">
        <p className="text-destructive">Failed to load analysis</p>
        <Button variant="outline" className="mt-4" onClick={() => refetch()}>
          <RefreshCw className="mr-2 h-4 w-4" />
          Retry
        </Button>
      </div>
    );
  }

  const handleExport = async (format: "json" | "pdf") => {
    try {
      const blob = await (format === "pdf"
        ? api.downloadReportPdf(id)
        : api.downloadReport(id));
      const url = window.URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `phishguard-report-${id}.${format}`;
      a.click();
      window.URL.revokeObjectURL(url);
      toast.success(`${format.toUpperCase()} report downloaded`);
    } catch {
      toast.error("Failed to download report");
    }
  };

  const riskLevel = analysis.risk_level ?? "safe";
  const criticalCount = analysis.findings.filter(
    (f) => f.severity === "critical",
  ).length;
  const highCount = analysis.findings.filter(
    (f) => f.severity === "high",
  ).length;

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-4">
          <Link href="/dashboard">
            <Button variant="ghost" size="icon">
              <ArrowLeft className="h-4 w-4" />
            </Button>
          </Link>
          <div>
            <div className="flex items-center gap-2">
              <h1 className="text-xl font-bold tracking-tight">
                Analysis Report
              </h1>
              <Badge
                variant={
                  analysis.status === "completed"
                    ? "safe"
                    : analysis.status === "failed"
                      ? "destructive"
                      : "secondary"
                }
              >
                {analysis.status}
              </Badge>
            </div>
            <p className="text-sm text-muted-foreground">
              {analysis.original_filename ?? `${analysis.source_type} analysis`}
              {" · "}
              {formatDate(analysis.created_at)}
              {analysis.analysis_duration_ms &&
                ` · ${formatDuration(analysis.analysis_duration_ms)}`}
            </p>
          </div>
        </div>
        <div className="flex items-center gap-2">
          <Button variant="outline" size="sm" onClick={() => refetch()}>
            <RefreshCw className="mr-2 h-4 w-4" />
            Refresh
          </Button>
          <Button variant="outline" size="sm" onClick={() => handleExport("json")}>
            <Download className="mr-2 h-4 w-4" />
            Export JSON
          </Button>
          <Button variant="outline" size="sm" onClick={() => handleExport("pdf")}>
            <Download className="mr-2 h-4 w-4" />
            Export PDF
          </Button>
        </div>
      </div>

      <QuickStats
        totalFindings={analysis.findings.length}
        criticalCount={criticalCount}
        highCount={highCount}
        urlCount={analysis.urls.length}
        durationMs={analysis.analysis_duration_ms}
      />

      <div className="grid gap-6 lg:grid-cols-2">
        <RiskScoreCard
          score={analysis.risk_score ?? 0}
          level={riskLevel}
          label={riskLevel.charAt(0).toUpperCase() + riskLevel.slice(1)}
          confidence={analysis.confidence_score ?? undefined}
        />

        <Card>
          <CardHeader>
            <CardTitle className="text-sm font-medium">
              Analysis Summary
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-3">
            <div className="flex justify-between text-sm">
              <span className="text-muted-foreground">Source</span>
              <span className="font-medium">{analysis.source_type}</span>
            </div>
            <div className="flex justify-between text-sm">
              <span className="text-muted-foreground">Confidence</span>
              <span className="font-medium">
                {analysis.confidence_score
                  ? `${(analysis.confidence_score * 100).toFixed(0)}%`
                  : "N/A"}
              </span>
            </div>
            <div className="flex justify-between text-sm">
              <span className="text-muted-foreground">URLs Found</span>
              <span className="font-medium">{analysis.urls.length}</span>
            </div>
            <div className="flex justify-between text-sm">
              <span className="text-muted-foreground">DNS Checks</span>
              <span className="font-medium">
                {analysis.dns_validations.length}
              </span>
            </div>
            <div className="flex justify-between text-sm">
              <span className="text-muted-foreground">Headers</span>
              <span className="font-medium">
                {analysis.email_headers.length}
              </span>
            </div>
          </CardContent>
        </Card>
      </div>

      {analysis.findings.filter((f) => f.category === "sender").length > 0 && (
        <SenderPanel findings={analysis.findings} />
      )}

      {analysis.threat_intel.length > 0 && (
        <ThreatIntelPanel
          results={analysis.threat_intel}
          findings={analysis.findings}
        />
      )}

      <RemediationPlan findings={analysis.findings} />

      <div className="grid gap-6 lg:grid-cols-2">
        <FindingsList findings={analysis.findings} />
        <div className="space-y-6">
          <URLList urls={analysis.urls} />
          <DNSPanel validations={analysis.dns_validations} />
        </div>
      </div>

      {analysis.email_headers.length > 0 && (
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <FileText className="h-4 w-4" />
              Email Headers
            </CardTitle>
          </CardHeader>
          <CardContent>
            <div className="space-y-2">
              {analysis.email_headers.map((header) => (
                <div
                  key={header.id}
                  className={`rounded-lg border p-3 text-sm ${
                    header.is_suspicious
                      ? "border-threat-high/30 bg-threat-high/5"
                      : "border-border/50"
                  }`}
                >
                  <div className="flex items-center gap-2">
                    <span className="font-medium text-primary">
                      {header.header_name}:
                    </span>
                    {header.is_suspicious && (
                      <Badge variant="high" className="text-[10px]">
                        Suspicious
                      </Badge>
                    )}
                  </div>
                  <p className="mt-1 font-mono text-xs text-muted-foreground break-all">
                    {header.header_value}
                  </p>
                  {header.anomalies && header.anomalies.length > 0 && (
                    <div className="mt-2 flex flex-wrap gap-1">
                      {header.anomalies.map((a, i) => (
                        <Badge
                          key={i}
                          variant="outline"
                          className="text-[10px]"
                        >
                          {a}
                        </Badge>
                      ))}
                    </div>
                  )}
                </div>
              ))}
            </div>
          </CardContent>
        </Card>
      )}

      {analysis.error_message && (
        <Card className="border-destructive/50">
          <CardHeader>
            <CardTitle className="text-destructive">Error</CardTitle>
          </CardHeader>
          <CardContent>
            <p className="text-sm text-destructive">{analysis.error_message}</p>
          </CardContent>
        </Card>
      )}
    </div>
  );
}

function SenderPanel({
  findings,
}: {
  findings: Array<{
    category: string;
    severity: string;
    title: string;
    description: string | null;
    detail: Record<string, unknown> | null;
    recommendation: string | null;
    finding_type?: string;
  }>;
}) {
  const senderFindings = findings.filter((f) => f.category === "sender");
  const [adding, setAdding] = useState(false);
  const [blocking, setBlocking] = useState(false);

  const senderEmail = getSenderEmailFromFindings(findings);
  const impersonationFinding = senderFindings.find((f) =>
    f.finding_type?.startsWith("sender_impersonation"),
  );
  const domainFinding = senderFindings.find((f) =>
    f.finding_type?.startsWith("sender_domain"),
  );

  const addToKnown = async () => {
    if (!senderEmail) return;
    setAdding(true);
    try {
      const res = await api.addKnownSender({ email: senderEmail });
      if (res.success) toast.success("Added to known senders");
      else toast.error(res.error ?? "Failed to add");
    } catch {
      toast.error("Failed to add sender");
    }
    setAdding(false);
  };

  const blockSender = async () => {
    if (!senderEmail) return;
    setBlocking(true);
    try {
      const res = await api.addBlockedSender({
        email: senderEmail,
        reason: "Flagged by analysis",
        pattern_type: "exact",
      });
      if (res.success) toast.success("Sender blocked");
      else toast.error(res.error ?? "Failed to block");
    } catch {
      toast.error("Failed to block sender");
    }
    setBlocking(false);
  };

  return (
    <Card className="border-orange-500/30">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-sm font-medium">
          <UserCheck className="h-4 w-4" />
          Sender Analysis
          <InfoTooltip
            content={
              <div className="space-y-1.5">
                <p>
                  Sender analysis evaluates the identity and reputation of the
                  email sender by checking:
                </p>
                <ul className="list-disc pl-3 space-y-0.5">
                  <li>
                    <strong>Known Senders</strong> — Whether this sender is in
                    your trusted contacts list
                  </li>
                  <li>
                    <strong>Blocked Senders</strong> — Whether this sender is on
                    your block list
                  </li>
                  <li>
                    <strong>Impersonation</strong> — Signs that the sender is
                    impersonating a known brand or person
                  </li>
                  <li>
                    <strong>Domain Typosquatting</strong> — Domain names that
                    mimic legitimate brands with slight misspellings
                  </li>
                  <li>
                    <strong>Domain Reputation</strong> — Historical trust score
                    of the sender's domain
                  </li>
                </ul>
                <p>
                  Use the <strong>Add to Known</strong> button to mark trusted
                  senders, or <strong>Block</strong> to prevent future emails
                  from this sender.
                </p>
              </div>
            }
            side="right"
          />
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-4">
        {senderEmail && (
          <div className="flex items-center justify-between rounded-lg border border-border/50 p-3">
            <div>
              <p className="text-sm font-mono">{senderEmail}</p>
              <p className="text-xs text-muted-foreground mt-0.5">
                {impersonationFinding
                  ? "Impersonation risk detected"
                  : domainFinding
                    ? "Domain reputation flagged"
                    : "Sender flagged"}
              </p>
            </div>
            <div className="flex items-center gap-2">
              <Button
                variant="outline"
                size="sm"
                onClick={addToKnown}
                disabled={adding}
              >
                <UserPlus className="mr-1 h-3 w-3" />
                {adding ? "Adding..." : "Add to Known"}
              </Button>
              <Button
                variant="destructive"
                size="sm"
                onClick={blockSender}
                disabled={blocking}
              >
                <Ban className="mr-1 h-3 w-3" />
                {blocking ? "Blocking..." : "Block"}
              </Button>
            </div>
          </div>
        )}

        <div className="space-y-2">
          {senderFindings.map((f, i) => (
            <div key={i} className="rounded-lg border border-border/50 p-3">
              <div className="flex items-center gap-2">
                <Badge
                  variant={
                    (
                      {
                        critical: "critical",
                        high: "high",
                        medium: "medium",
                        low: "low",
                        safe: "safe",
                        info: "secondary",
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
                    )[f.severity] ?? "outline"
                  }
                  className="text-[10px]"
                >
                  {f.severity}
                </Badge>
                <span className="text-sm font-medium">{f.title}</span>
              </div>
              {f.description && (
                <p className="mt-1 text-xs text-muted-foreground">
                  {f.description}
                </p>
              )}
              {f.recommendation && (
                <p className="mt-1 text-xs text-destructive">
                  {f.recommendation}
                </p>
              )}
              {f.detail && Object.keys(f.detail).length > 0 && (
                <div className="mt-2 flex flex-wrap gap-1">
                  {Object.entries(f.detail).map(([k, v]) => (
                    <Badge key={k} variant="outline" className="text-[10px]">
                      {k}: {String(v)}
                    </Badge>
                  ))}
                </div>
              )}
            </div>
          ))}
        </div>
      </CardContent>
    </Card>
  );
}
