"use client";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { cn } from "@/lib/utils";
import { api } from "@/lib/api";
import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  Globe,
  Loader2,
  Search,
  XCircle,
} from "lucide-react";
import { useState } from "react";

interface DNSResult {
  domain: string;
  results: Record<string, DNSRecordResult>;
  findings: Array<{
    category: string;
    finding_type: string;
    severity: string;
    title: string;
    description: string | null;
    recommendation: string | null;
  }>;
  risk_score: number;
}

interface DNSRecordResult {
  record_type: string;
  domain: string;
  selector: string | null;
  status: string;
  raw_records: string[];
  parsed_result: Record<string, unknown> | null;
  is_valid: boolean;
  warnings: string[];
  errors: string[];
  response_time_ms: number | null;
}

const statusConfig: Record<
  string,
  { icon: typeof CheckCircle2; color: string; label: string }
> = {
  pass: { icon: CheckCircle2, color: "text-threat-safe", label: "Pass" },
  fail: { icon: XCircle, color: "text-threat-critical", label: "Fail" },
  error: { icon: AlertTriangle, color: "text-threat-high", label: "Error" },
  not_found: {
    icon: AlertTriangle,
    color: "text-threat-medium",
    label: "Not Found",
  },
};

export function DNSForm() {
  const [domain, setDomain] = useState("");
  const [selector, setSelector] = useState("default");
  const [result, setResult] = useState<DNSResult | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!domain.trim()) return;
    setLoading(true);
    setError(null);
    setResult(null);
    try {
      const res = await api.validateDns(domain.trim(), selector.trim() || "default");
      if (res.success && res.data) {
        setResult(res.data);
      } else {
        setError(res.error ?? "Validation failed");
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Validation failed");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <Card>
        <CardHeader>
          <CardTitle>DNS Record Check</CardTitle>
        </CardHeader>
        <CardContent>
          <form onSubmit={handleSubmit} className="space-y-4">
            <div className="space-y-2">
              <label className="text-sm font-medium">Domain</label>
              <input
                type="text"
                value={domain}
                onChange={(e) => setDomain(e.target.value)}
                placeholder="example.com"
                className="flex h-10 w-full rounded-md border border-input bg-background px-3 py-2 text-sm ring-offset-background file:border-0 file:bg-transparent file:text-sm file:font-medium placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 disabled:cursor-not-allowed disabled:opacity-50"
                required
              />
            </div>
            <div className="space-y-2">
              <label className="text-sm font-medium">
                DKIM Selector{" "}
                <span className="text-muted-foreground">(default)</span>
              </label>
              <input
                type="text"
                value={selector}
                onChange={(e) => setSelector(e.target.value)}
                placeholder="default"
                className="flex h-10 w-full rounded-md border border-input bg-background px-3 py-2 text-sm ring-offset-background file:border-0 file:bg-transparent file:text-sm file:font-medium placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 disabled:cursor-not-allowed disabled:opacity-50"
              />
            </div>
            <Button type="submit" disabled={loading || !domain.trim()}>
              {loading ? (
                <Loader2 className="mr-2 h-4 w-4 animate-spin" />
              ) : (
                <Search className="mr-2 h-4 w-4" />
              )}
              Validate DNS
            </Button>
          </form>
        </CardContent>
      </Card>

      {error && (
        <Card>
          <CardContent className="p-4">
            <p className="text-sm text-threat-critical flex items-center gap-2">
              <XCircle className="h-4 w-4" />
              {error}
            </p>
          </CardContent>
        </Card>
      )}

      {result && (
        <>
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Globe className="h-5 w-5 text-primary" />
                DNS Records for {result.domain}
                <span
                  className={cn(
                    "ml-auto text-sm font-bold",
                    result.risk_score >= 50
                      ? "text-threat-critical"
                      : result.risk_score >= 25
                        ? "text-threat-high"
                        : result.risk_score > 0
                          ? "text-threat-medium"
                          : "text-threat-safe",
                  )}
                >
                  Risk Score: {result.risk_score}/100
                </span>
              </CardTitle>
            </CardHeader>
          </Card>

          {(["spf", "dkim", "dmarc", "mx"] as const).map((key) => {
            const record = result.results[key];
            if (!record) return null;
            const config = (statusConfig[record.status] ?? statusConfig.error)!;
            const Icon = config.icon;
            return (
              <Card key={key}>
                <CardHeader>
                  <CardTitle className="flex items-center gap-2">
                    <Icon className={`h-4 w-4 ${config.color}`} />
                    {record.record_type} Record
                    <span className="ml-auto flex items-center gap-2">
                      {record.response_time_ms && (
                        <span className="flex items-center gap-1 text-xs text-muted-foreground font-normal">
                          <Clock className="h-3 w-3" />
                          {record.response_time_ms}ms
                        </span>
                      )}
                      <span
                        className={cn(
                          "text-sm font-normal rounded px-2 py-0.5 text-xs",
                          record.status === "pass"
                            ? "bg-threat-safe/10 text-threat-safe"
                            : record.status === "not_found"
                              ? "bg-threat-medium/10 text-threat-medium"
                              : "bg-threat-high/10 text-threat-high",
                        )}
                      >
                        {config.label}
                      </span>
                    </span>
                  </CardTitle>
                </CardHeader>
                <CardContent className="space-y-3">
                  {record.domain && (
                    <p className="text-xs text-muted-foreground">
                      Domain: {record.domain}
                      {record.selector && ` · Selector: ${record.selector}`}
                    </p>
                  )}
                  {record.raw_records && record.raw_records.length > 0 && (
                    <div className="rounded-md bg-secondary/50 p-2 space-y-1">
                      {record.raw_records.map((r, i) => (
                        <p
                          key={i}
                          className="text-xs font-mono text-muted-foreground break-all"
                        >
                          {r}
                        </p>
                      ))}
                    </div>
                  )}
                  {record.warnings && record.warnings.length > 0 && (
                    <div className="space-y-1">
                      {record.warnings.map((w, i) => (
                        <p
                          key={i}
                          className="text-xs text-threat-medium flex items-center gap-1"
                        >
                          <AlertTriangle className="h-3 w-3 shrink-0" />
                          {w}
                        </p>
                      ))}
                    </div>
                  )}
                  {record.errors && record.errors.length > 0 && (
                    <div className="space-y-1">
                      {record.errors.map((e, i) => (
                        <p
                          key={i}
                          className="text-xs text-threat-critical flex items-center gap-1"
                        >
                          <XCircle className="h-3 w-3 shrink-0" />
                          {e}
                        </p>
                      ))}
                    </div>
                  )}
                </CardContent>
              </Card>
            );
          })}

          {result.findings.length > 0 && (
            <Card>
              <CardHeader>
                <CardTitle>Findings ({result.findings.length})</CardTitle>
              </CardHeader>
              <CardContent className="space-y-2">
                {result.findings.map((f, i) => (
                  <div
                    key={i}
                    className="rounded-lg border border-border/50 p-3"
                  >
                    <div className="flex items-center gap-2">
                      <AlertTriangle
                        className={cn(
                          "h-4 w-4",
                          f.severity === "high" || f.severity === "critical"
                            ? "text-threat-critical"
                            : "text-threat-medium",
                        )}
                      />
                      <p className="text-sm font-medium">{f.title}</p>
                    </div>
                    {f.description && (
                      <p className="mt-1 text-xs text-muted-foreground">
                        {f.description}
                      </p>
                    )}
                    {f.recommendation && (
                      <p className="mt-1 text-xs text-threat-safe">
                        {f.recommendation}
                      </p>
                    )}
                  </div>
                ))}
              </CardContent>
            </Card>
          )}
        </>
      )}
    </div>
  );
}
