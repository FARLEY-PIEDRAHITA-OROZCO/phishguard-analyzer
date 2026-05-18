"use client";

import { Card, CardContent } from "@/components/ui/card";
import { InfoTooltip } from "@/components/ui";
import { AlertTriangle, FileSearch, Globe, Shield, Timer } from "lucide-react";
import { motion } from "framer-motion";

interface QuickStatsProps {
  totalFindings: number;
  criticalCount: number;
  highCount: number;
  urlCount: number;
  durationMs: number | null;
}

export function QuickStats({
  totalFindings,
  criticalCount,
  highCount,
  urlCount,
  durationMs,
}: QuickStatsProps) {
  const stats = [
    {
      icon: AlertTriangle,
      label: "Critical Issues",
      value: criticalCount,
      color: "text-threat-critical",
      bg: "risk-critical-bg",
      tooltip:
        "Critical findings indicate confirmed malicious indicators that require immediate attention. These include verified malware, phishing URLs, DMARC failures with high confidence, or known malicious IPs/domains with strong evidence.",
    },
    {
      icon: Shield,
      label: "High Issues",
      value: highCount,
      color: "text-threat-high",
      bg: "risk-high-bg",
      tooltip:
        "High-risk findings are strong indicators of phishing or malicious activity. These may include suspicious URLs with homoglyphs/punycode, SPF/DKIM authentication failures, or unverified sender domains with suspicious reputations.",
    },
    {
      icon: FileSearch,
      label: "Total Findings",
      value: totalFindings,
      color: "text-primary",
      bg: "bg-primary/10",
      tooltip:
        "The total number of security findings detected during analysis. Each finding represents a specific anomaly or potential threat identified across all analysis engines: headers, URLs, DNS, sender, attachments, and threat intelligence.",
    },
    {
      icon: Globe,
      label: "URLs Found",
      value: urlCount,
      color: "text-threat-medium",
      bg: "risk-medium-bg",
      tooltip:
        "The number of URLs extracted from the email content. Each URL is analyzed for phishing indicators including punycode (internationalized domain name spoofing), homoglyph attacks (visually similar characters), typosquatting (misspelled domains), suspicious TLDs, and shortened URLs.",
    },
    {
      icon: Timer,
      label: "Duration",
      value: durationMs ? formatTime(durationMs) : "N/A",
      color: "text-muted-foreground",
      bg: "bg-secondary",
      tooltip:
        "The total time taken to complete the full analysis pipeline: email parsing, header authentication analysis (SPF/DKIM/DMARC), URL scanning, DNS validation, sender reputation checks, attachment scanning, and parallel threat intelligence lookups across all configured providers.",
    },
  ];

  function formatTime(ms: number): string {
    if (ms < 1000) return `${ms}ms`;
    return `${(ms / 1000).toFixed(1)}s`;
  }

  return (
    <div className="grid grid-cols-2 gap-3 lg:grid-cols-5">
      {stats.map((stat, index) => (
        <motion.div
          key={stat.label}
          initial={{ opacity: 0, y: 20 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.4, delay: index * 0.1 }}
        >
          <Card>
            <CardContent className="p-4">
              <div className="flex items-center gap-3">
                <div className={`rounded-lg p-2 ${stat.bg}`}>
                  <stat.icon className={`h-4 w-4 ${stat.color}`} />
                </div>
                <div className="flex-1 min-w-0">
                  <div className="flex items-center gap-1.5">
                    <p className="text-2xl font-bold">{stat.value}</p>
                    <InfoTooltip content={stat.tooltip} />
                  </div>
                  <p className="text-xs text-muted-foreground">{stat.label}</p>
                </div>
              </div>
            </CardContent>
          </Card>
        </motion.div>
      ))}
    </div>
  );
}
