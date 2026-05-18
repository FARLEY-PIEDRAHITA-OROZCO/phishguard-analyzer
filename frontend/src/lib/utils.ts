import { type ClassValue, clsx } from "clsx";
import { twMerge } from "tailwind-merge";

export function cn(...inputs: ClassValue[]): string {
  return twMerge(clsx(inputs));
}

export function formatDate(date: string | null | undefined): string {
  if (!date) return "N/A";
  try {
    return new Intl.DateTimeFormat("en-US", {
      year: "numeric",
      month: "short",
      day: "numeric",
      hour: "2-digit",
      minute: "2-digit",
      timeZoneName: "short",
    }).format(new Date(date));
  } catch {
    return "Invalid date";
  }
}

export function formatDuration(ms: number | null | undefined): string {
  if (!ms) return "N/A";
  if (ms < 1000) return `${ms}ms`;
  if (ms < 60000) return `${(ms / 1000).toFixed(1)}s`;
  return `${Math.floor(ms / 60000)}m ${Math.round((ms % 60000) / 1000)}s`;
}

export function truncate(str: string, length: number): string {
  if (str.length <= length) return str;
  return str.slice(0, length) + "...";
}

export function getRiskLevelColor(level: string): string {
  const colors: Record<string, string> = {
    safe: "text-threat-safe",
    low: "text-threat-low",
    medium: "text-threat-medium",
    high: "text-threat-high",
    critical: "text-threat-critical",
  };
  return colors[level] ?? "text-muted-foreground";
}

export function getRiskLevelBg(level: string): string {
  const bg: Record<string, string> = {
    safe: "risk-safe-bg",
    low: "risk-low-bg",
    medium: "risk-medium-bg",
    high: "risk-high-bg",
    critical: "risk-critical-bg",
  };
  return bg[level] ?? "bg-secondary";
}

export function getSeverityIcon(severity: string): string {
  const icons: Record<string, string> = {
    critical: "alert-triangle",
    high: "alert-circle",
    medium: "alert-octagon",
    low: "info",
    info: "help-circle",
  };
  return icons[severity] ?? "help-circle";
}

export function getSenderEmailFromFindings(
  findings: Array<{ category: string; detail: Record<string, unknown> | null }>,
): string | null {
  for (const f of findings) {
    if (f.category === "sender" && f.detail?.email)
      return f.detail.email as string;
  }
  return null;
}

export function getSenderDomainFromFindings(
  findings: Array<{ category: string; detail: Record<string, unknown> | null }>,
): string | null {
  for (const f of findings) {
    if (f.category === "sender" && f.detail?.domain)
      return f.detail.domain as string;
  }
  return null;
}

export function getFindingTypeLabel(type: string): string {
  const labels: Record<string, string> = {
    spf_fail: "SPF Failure",
    spf_pass: "SPF Pass",
    spf_neutral: "SPF Neutral",
    spf_none: "No SPF",
    dkim_fail: "DKIM Failure",
    dkim_pass: "DKIM Pass",
    dmarc_fail: "DMARC Failure",
    dmarc_pass: "DMARC Pass",
    punycode_url: "Punycode URL",
    homoglyph_detected: "Homoglyph Attack",
    typosquatting_detected: "Typosquatting",
    suspicious_tld: "Suspicious TLD",
    shortened_url: "Shortened URL",
    url_contains_at: "@ in URL",
    ip_address_url: "IP URL",
    suspicious_file_extension: "Suspicious Extension",
    missing_from: "Missing From",
    return_path_mismatch: "Return-Path Mismatch",
    reply_to_domain_mismatch: "Reply-To Mismatch",
    dmarc_record_missing: "No DMARC Record",
    spf_record_missing: "No SPF Record",
    dkim_record_missing: "No DKIM Record",
    known_malicious_ip: "Known Malicious IP (Threat Intel)",
    known_malicious_domain: "Known Malicious Domain (Threat Intel)",
    known_malicious_url: "Known Malicious URL (Threat Intel)",
  };
  return labels[type] ?? type.replace(/_/g, " ");
}

export function getProviderLabel(name: string): string {
  const labels: Record<string, string> = {
    virustotal: "VirusTotal",
    abuseipdb: "AbuseIPDB",
    alienvault_otx: "AlienVault OTX",
    spamhaus: "Spamhaus",
    google_safebrowsing: "Google Safe Browsing",
    phishtank: "Phishtank",
    urlscan: "URLScan.io",
  };
  return labels[name] ?? name.replace(/_/g, " ");
}
