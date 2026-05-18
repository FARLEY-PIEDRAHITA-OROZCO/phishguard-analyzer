"use client";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { InfoTooltip } from "@/components/ui";
import { Skeleton } from "@/components/ui/skeleton";
import { useAnalysesList } from "@/hooks/useAnalysis";
import { formatDate } from "@/lib/utils";
import { ProviderReliability } from "@/components/dashboard";
import {
  BarChart3,
  Download,
  FileSearch,
  Globe,
  History,
  ScrollText,
  Shield,
  Upload,
} from "lucide-react";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { useEffect, useMemo, useState } from "react";
import {
  Bar,
  BarChart,
  ResponsiveContainer,
  Tooltip as RechartsTooltip,
  XAxis,
  YAxis,
} from "recharts";

type TimeRange = "7d" | "30d" | "90d" | "all";

const RANGE_LABEL: Record<TimeRange, string> = {
  "7d": "7 days",
  "30d": "30 days",
  "90d": "90 days",
  all: "All time",
};

function isWithinRange(dateStr: string, range: TimeRange): boolean {
  if (range === "all") return true;
  const d = new Date(dateStr);
  const now = new Date();
  const days = range === "7d" ? 7 : range === "30d" ? 30 : 90;
  const cutoff = new Date(now.getTime() - days * 86400000);
  return d >= cutoff;
}

export default function DashboardPage() {
  const searchParams = useSearchParams();
  const [tab, setTab] = useState<"overview" | "history" | "stats" | "reports">(
    "overview",
  );

  useEffect(() => {
    const t = searchParams.get("tab");
    if (t === "history" || t === "stats" || t === "reports") {
      setTab(t);
    } else {
      setTab("overview");
    }
  }, [searchParams]);
  const [timeRange, setTimeRange] = useState<TimeRange>("30d");
  const [statusFilter, setStatusFilter] = useState("");
  const [riskLevelFilter, setRiskLevelFilter] = useState("");
  const [searchQuery, setSearchQuery] = useState("");
  const { data: analysesData, isLoading } = useAnalysesList(
    1,
    50,
    statusFilter || undefined,
    riskLevelFilter || undefined,
    searchQuery || undefined,
  );

  const filtered = useMemo(
    () =>
      analysesData?.data?.filter((a) =>
        isWithinRange(a.created_at ?? "", timeRange),
      ) ?? [],
    [analysesData, timeRange],
  );

  const tabs = [
    { id: "overview" as const, label: "Overview", icon: Shield },
    { id: "history" as const, label: "History", icon: History },
    { id: "stats" as const, label: "Statistics", icon: BarChart3 },
    { id: "reports" as const, label: "Reports", icon: ScrollText },
  ];

  const chartData = useMemo(() => {
    if (!filtered.length) return [];
    const grouped: Record<
      string,
      {
        date: string;
        safe: number;
        low: number;
        medium: number;
        high: number;
        critical: number;
      }
    > = {};
    for (const a of filtered) {
      if (!a.created_at) continue;
      const day = a.created_at.slice(0, 10);
      if (!grouped[day])
        grouped[day] = {
          date: day,
          safe: 0,
          low: 0,
          medium: 0,
          high: 0,
          critical: 0,
        };
      const level = a.risk_level ?? "safe";
      if (level in grouped[day])
        grouped[day][level as keyof (typeof grouped)[string]]++;
    }
    return Object.values(grouped).sort((a, b) => a.date.localeCompare(b.date));
  }, [filtered]);

  const critical = filtered.filter((a) => a.risk_level === "critical").length;
  const high = filtered.filter((a) => a.risk_level === "high").length;
  const medium = filtered.filter((a) => a.risk_level === "medium").length;
  const total = filtered.length;

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold tracking-tight">Dashboard</h1>
          <p className="text-sm text-muted-foreground">
            PhishGuard Analyzer - Email Security Analysis Platform
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Link href="/analysis/upload">
            <Button>
              <Upload className="mr-2 h-4 w-4" />
              New Analysis
            </Button>
          </Link>
        </div>
      </div>

      <div className="grid gap-4 md:grid-cols-3">
        <Link href="/analysis/upload">
          <Card className="transition-all duration-200 hover:border-primary/50 hover:shadow-lg hover:shadow-primary/5">
            <CardContent className="flex flex-col items-center p-6">
              <div className="mb-3 rounded-full bg-primary/10 p-3">
                <Upload className="h-6 w-6 text-primary" />
              </div>
              <h3 className="text-sm font-medium">Upload Email</h3>
              <p className="mt-1 text-xs text-muted-foreground text-center">
                Analyze .eml files for threats
              </p>
            </CardContent>
          </Card>
        </Link>
        <Link href="/analysis/headers">
          <Card className="transition-all duration-200 hover:border-primary/50 hover:shadow-lg hover:shadow-primary/5">
            <CardContent className="flex flex-col items-center p-6">
              <div className="mb-3 rounded-full bg-primary/10 p-3">
                <FileSearch className="h-6 w-6 text-primary" />
              </div>
              <h3 className="text-sm font-medium">Analyze Headers</h3>
              <p className="mt-1 text-xs text-muted-foreground text-center">
                Paste raw email headers
              </p>
            </CardContent>
          </Card>
        </Link>
        <Link href="/analysis/urls">
          <Card className="transition-all duration-200 hover:border-primary/50 hover:shadow-lg hover:shadow-primary/5">
            <CardContent className="flex flex-col items-center p-6">
              <div className="mb-3 rounded-full bg-primary/10 p-3">
                <Globe className="h-6 w-6 text-primary" />
              </div>
              <h3 className="text-sm font-medium">URL Scan</h3>
              <p className="mt-1 text-xs text-muted-foreground text-center">
                Analyze suspicious URLs
              </p>
            </CardContent>
          </Card>
        </Link>
        <Link href="/analysis/dns">
          <Card className="transition-all duration-200 hover:border-primary/50 hover:shadow-lg hover:shadow-primary/5">
            <CardContent className="flex flex-col items-center p-6">
              <div className="mb-3 rounded-full bg-primary/10 p-3">
                <Shield className="h-6 w-6 text-primary" />
              </div>
              <h3 className="text-sm font-medium">DNS Validator</h3>
              <p className="mt-1 text-xs text-muted-foreground text-center">
                Check SPF, DKIM, DMARC records
              </p>
            </CardContent>
          </Card>
        </Link>
      </div>

      <div className="space-y-1">
        <div className="flex items-center gap-1 rounded-lg bg-secondary p-1">
          {tabs.map((t) => (
            <button
              key={t.id}
              onClick={() => setTab(t.id)}
              className={`flex items-center gap-2 rounded-md px-3 py-2 text-sm font-medium transition-all ${
                tab === t.id
                  ? "bg-background text-foreground shadow-sm"
                  : "text-muted-foreground hover:text-foreground"
              }`}
            >
              <t.icon className="h-4 w-4" />
              {t.label}
            </button>
          ))}
        </div>
      </div>

      {tab === "history" && (
        <Card>
          <CardHeader>
            <CardTitle className="text-lg">Recent Analyses</CardTitle>
          </CardHeader>
          <CardContent>
            <div className="mb-4 flex flex-wrap gap-2">
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search by filename..."
                className="flex h-9 rounded-md border border-input bg-background px-3 py-1 text-sm ring-offset-background placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring w-48"
              />
              <select
                value={statusFilter}
                onChange={(e) => setStatusFilter(e.target.value)}
                className="flex h-9 rounded-md border border-input bg-background px-3 py-1 text-sm ring-offset-background focus-visible:outline-none focus-visible:ring-2"
              >
                <option value="">All Statuses</option>
                <option value="completed">Completed</option>
                <option value="pending">Pending</option>
                <option value="processing">Processing</option>
                <option value="failed">Failed</option>
              </select>
              <select
                value={riskLevelFilter}
                onChange={(e) => setRiskLevelFilter(e.target.value)}
                className="flex h-9 rounded-md border border-input bg-background px-3 py-1 text-sm ring-offset-background focus-visible:outline-none focus-visible:ring-2"
              >
                <option value="">All Risk Levels</option>
                <option value="safe">Safe</option>
                <option value="low">Low</option>
                <option value="medium">Medium</option>
                <option value="high">High</option>
                <option value="critical">Critical</option>
              </select>
            </div>
            {isLoading ? (
              <div className="space-y-3">
                {[...Array(5)].map((_, i) => (
                  <Skeleton key={i} className="h-16 w-full" />
                ))}
              </div>
            ) : analysesData?.data && analysesData.data.length > 0 ? (
              <div className="space-y-2">
                {analysesData.data.map((analysis) => (
                  <Link
                    key={analysis.id}
                    href={`/analysis/${analysis.id}`}
                    className="flex items-center justify-between rounded-lg border border-border/50 p-3 transition-all duration-200 hover:bg-accent"
                  >
                    <div className="flex items-center gap-3">
                      <div className="flex h-8 w-8 items-center justify-center rounded-full bg-secondary">
                        <FileSearch className="h-4 w-4 text-muted-foreground" />
                      </div>
                      <div>
                        <p className="text-sm font-medium">
                          {analysis.original_filename ??
                            `${analysis.source_type} analysis`}
                        </p>
                        <p className="text-xs text-muted-foreground">
                          {formatDate(analysis.created_at)}
                        </p>
                      </div>
                    </div>
                    <div className="flex items-center gap-2">
                      <Badge
                        variant={
                          analysis.risk_level === "critical" ||
                          analysis.risk_level === "high"
                            ? "destructive"
                            : analysis.risk_level === "medium"
                              ? "medium"
                              : analysis.risk_level === "low"
                                ? "low"
                                : "safe"
                        }
                      >
                        {analysis.risk_score?.toFixed(0) ?? "?"}
                      </Badge>
                      <Badge variant="secondary" className="text-[10px]">
                        {analysis.status}
                      </Badge>
                    </div>
                  </Link>
                ))}
              </div>
            ) : (
              <div className="flex flex-col items-center justify-center py-12 text-muted-foreground">
                <History className="mb-2 h-8 w-8" />
                <p className="text-sm">No analyses yet</p>
                <p className="text-xs">Upload an email to get started</p>
              </div>
            )}
          </CardContent>
        </Card>
      )}

      {tab === "overview" && (
        <Card>
          <CardHeader>
            <CardTitle>Welcome to PhishGuard Analyzer</CardTitle>
          </CardHeader>
          <CardContent className="space-y-4">
            <p className="text-sm text-muted-foreground">
              PhishGuard Analyzer is a professional email security analysis
              platform. Upload suspicious emails or paste raw headers to:
            </p>
            <ul className="space-y-2 text-sm text-muted-foreground">
              {[
                "Analyze SPF, DKIM, and DMARC authentication",
                "Extract and analyze URLs for phishing indicators",
                "Detect homoglyph attacks, typosquatting, and punycode",
                "Validate DNS records and email routing",
                "Get a comprehensive risk score with detailed findings",
                "Generate professional security reports",
              ].map((item, i) => (
                <li key={i} className="flex items-center gap-2">
                  <Shield className="h-4 w-4 text-primary" />
                  {item}
                </li>
              ))}
            </ul>
          </CardContent>
        </Card>
      )}

      {tab === "stats" && (
        <div className="space-y-6">
          <div className="grid grid-cols-4 gap-3">
            <Card>
              <CardContent className="p-4">
                <p className="text-2xl font-bold">{total}</p>
                <p className="text-xs text-muted-foreground">Total Analyzed</p>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="p-4">
                <p className="text-2xl font-bold text-threat-critical">
                  {critical}
                </p>
                <p className="text-xs text-muted-foreground">Critical</p>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="p-4">
                <p className="text-2xl font-bold text-threat-high">{high}</p>
                <p className="text-xs text-muted-foreground">High Risk</p>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="p-4">
                <p className="text-2xl font-bold text-threat-medium">
                  {medium}
                </p>
                <p className="text-xs text-muted-foreground">Medium Risk</p>
              </CardContent>
            </Card>
          </div>

          <div className="grid gap-6 lg:grid-cols-2">
            {chartData.length > 0 ? (
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center justify-between w-full">
                    <div className="flex items-center gap-1.5">
                      <span>Risk Trends</span>
                      <InfoTooltip content="Daily breakdown of analysis risk levels over time. Stacked bars show how many analyses per day fell into each risk category." />
                    </div>
                    <div className="flex items-center gap-1">
                      {(["7d", "30d", "90d", "all"] as TimeRange[]).map((r) => (
                        <button
                          key={r}
                          onClick={() => setTimeRange(r)}
                          className={`rounded px-2 py-0.5 text-[11px] font-medium transition-colors ${
                            timeRange === r
                              ? "bg-primary text-primary-foreground"
                              : "text-muted-foreground hover:text-foreground"
                          }`}
                        >
                          {RANGE_LABEL[r]}
                        </button>
                      ))}
                    </div>
                  </CardTitle>
                </CardHeader>
                <CardContent>
                  <ResponsiveContainer width="100%" height={300}>
                    <BarChart data={chartData}>
                      <XAxis
                        dataKey="date"
                        tick={{ fontSize: 11 }}
                        tickFormatter={(v) => v.slice(5)}
                      />
                      <YAxis tick={{ fontSize: 11 }} />
                      <RechartsTooltip />
                      <Bar
                        dataKey="safe"
                        stackId="a"
                        fill="#22c55e"
                        name="Safe"
                      />
                      <Bar
                        dataKey="low"
                        stackId="a"
                        fill="#eab308"
                        name="Low"
                      />
                      <Bar
                        dataKey="medium"
                        stackId="a"
                        fill="#f97316"
                        name="Medium"
                      />
                      <Bar
                        dataKey="high"
                        stackId="a"
                        fill="#ef4444"
                        name="High"
                      />
                      <Bar
                        dataKey="critical"
                        stackId="a"
                        fill="#dc2626"
                        name="Critical"
                      />
                    </BarChart>
                  </ResponsiveContainer>
                </CardContent>
              </Card>
            ) : (
              <Card>
                <CardHeader>
                  <CardTitle>Statistics</CardTitle>
                </CardHeader>
                <CardContent>
                  <div className="flex flex-col items-center justify-center py-12 text-muted-foreground">
                    <BarChart3 className="mb-2 h-8 w-8" />
                    <p className="text-sm">No data yet</p>
                    <p className="text-xs">
                      Run more analyses to see statistics and trends
                    </p>
                  </div>
                </CardContent>
              </Card>
            )}
            <ProviderReliability />
          </div>
        </div>
      )}

      {tab === "reports" && (
        <div className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle>Generate Reports</CardTitle>
            </CardHeader>
            <CardContent className="space-y-4">
              <p className="text-sm text-muted-foreground">
                Export your analysis results as structured JSON reports for
                documentation, compliance, or further processing.
              </p>
              <div className="space-y-3">
                {analysesData?.data && analysesData.data.length > 0 ? (
                  analysesData.data.slice(0, 5).map((a) => (
                    <div
                      key={a.id}
                      className="flex items-center justify-between rounded-lg border border-border/50 p-3"
                    >
                      <div className="min-w-0 flex-1">
                        <p className="text-sm font-medium truncate">
                          {a.original_filename ?? `${a.source_type} analysis`}
                        </p>
                        <p className="text-xs text-muted-foreground">
                          {formatDate(a.created_at)}
                          {" · Score: "}
                          <span
                            className={
                              a.risk_level === "critical" ||
                              a.risk_level === "high"
                                ? "text-threat-high"
                                : a.risk_level === "medium"
                                  ? "text-threat-medium"
                                  : "text-muted-foreground"
                            }
                          >
                            {a.risk_score?.toFixed(0) ?? "?"}/100
                          </span>
                        </p>
                      </div>
                      <Link href={`/analysis/${a.id}`} className="shrink-0">
                        <Button variant="outline" size="sm">
                          <Download className="mr-1 h-3 w-3" />
                          Export
                        </Button>
                      </Link>
                    </div>
                  ))
                ) : (
                  <p className="text-sm text-muted-foreground text-center py-8">
                    No analyses available yet. Upload an email to get started.
                  </p>
                )}
              </div>
            </CardContent>
          </Card>
        </div>
      )}
    </div>
  );
}
