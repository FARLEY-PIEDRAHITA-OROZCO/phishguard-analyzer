"use client";

import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { InfoTooltip } from "@/components/ui";
import type { DNSValidation } from "@/types";
import { AlertTriangle, CheckCircle2, Clock, XCircle } from "lucide-react";

interface DNSPanelProps {
  validations: DNSValidation[];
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

const DNS_TOOLTIPS: Record<string, string> = {
  SPF: "Sender Policy Framework — specifies which mail servers are authorized to send email for a domain. A failing SPF check means the email may have been sent from an unauthorized server, which is a common phishing technique.",
  DKIM: "DomainKeys Identified Mail — uses cryptographic digital signatures to verify that an email was not tampered with during transit. A failing DKIM check means the signature could not be validated, indicating possible email modification or forgery.",
  DMARC:
    "Domain-based Message Authentication, Reporting & Conformance — tells receiving mail servers how to handle emails that fail SPF and/or DKIM checks. A DMARC failure with a reject policy strongly indicates a spoofing attempt.",
  MX: "Mail Exchange records specify the mail servers responsible for receiving email for a domain. Missing or misconfigured MX records may indicate the domain is not legitimate or is being misused.",
};

export function DNSPanel({ validations }: DNSPanelProps) {
  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-1.5">
          <span>DNS Validations</span>
          <InfoTooltip
            content={
              <div className="space-y-1.5">
                <p>
                  DNS validations check the domain's email authentication
                  records. These records help prevent email spoofing and
                  phishing by verifying that an email is legitimate.
                </p>
                <p>
                  <strong>How to interpret:</strong>
                </p>
                <ul className="list-disc pl-3 space-y-0.5">
                  <li>
                    <span className="text-threat-safe">Pass</span> — Record
                    found and valid
                  </li>
                  <li>
                    <span className="text-threat-critical">Fail</span> — Record
                    found but validation failed
                  </li>
                  <li>
                    <span className="text-threat-medium">Not Found</span> — No
                    record published for this domain
                  </li>
                  <li>
                    <span className="text-threat-high">Error</span> — DNS lookup
                    encountered an error
                  </li>
                </ul>
              </div>
            }
            side="right"
          />
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-3">
        {validations.length === 0 && (
          <p className="py-8 text-center text-sm text-muted-foreground">
            No DNS validations performed
          </p>
        )}
        {validations.map((dns) => {
          const config = (statusConfig[dns.status] ?? statusConfig.error)!;
          const Icon = config.icon;

          return (
            <div
              key={dns.id}
              className="rounded-lg border border-border/50 p-3"
            >
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-3">
                  <Icon className={`h-4 w-4 ${config.color}`} />
                  <div>
                    <div className="flex items-center gap-1.5">
                      <p className="text-sm font-medium">
                        {dns.record_type} Record
                      </p>
                      <InfoTooltip
                        content={
                          DNS_TOOLTIPS[dns.record_type] ??
                          "DNS records define how email servers handle messages for this domain. They are critical for email authentication and security."
                        }
                      />
                    </div>
                    <p className="text-xs text-muted-foreground">
                      {dns.domain}
                      {dns.selector && ` · ${dns.selector}`}
                    </p>
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  {dns.response_time_ms && (
                    <span className="flex items-center gap-1 text-xs text-muted-foreground">
                      <Clock className="h-3 w-3" />
                      {dns.response_time_ms}ms
                    </span>
                  )}
                  <Badge
                    variant={
                      dns.status === "pass"
                        ? "safe"
                        : dns.status === "fail"
                          ? "critical"
                          : dns.status === "not_found"
                            ? "medium"
                            : "high"
                    }
                  >
                    {config.label}
                  </Badge>
                </div>
              </div>

              {dns.raw_records && dns.raw_records.length > 0 && (
                <div className="mt-2 rounded-md bg-secondary/50 p-2">
                  {dns.raw_records.map((record, i) => (
                    <p
                      key={i}
                      className="text-xs font-mono text-muted-foreground break-all"
                    >
                      {record}
                    </p>
                  ))}
                </div>
              )}

              {dns.warnings && dns.warnings.length > 0 && (
                <div className="mt-2 space-y-1">
                  {dns.warnings.map((w, i) => (
                    <p
                      key={i}
                      className="text-xs text-threat-medium flex items-center gap-1"
                    >
                      <AlertTriangle className="h-3 w-3" />
                      {w}
                    </p>
                  ))}
                </div>
              )}
            </div>
          );
        })}
      </CardContent>
    </Card>
  );
}
