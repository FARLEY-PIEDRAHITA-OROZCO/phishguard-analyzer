"use client";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import { cn } from "@/lib/utils";
import { BookOpen } from "lucide-react";
import { useState } from "react";

interface GlossaryEntry {
  term: string;
  definition: string;
  category: string;
}

const glossary: GlossaryEntry[] = [
  {
    term: "SPF",
    definition:
      "Sender Policy Framework — an email authentication method that specifies which mail servers are authorized to send emails for a domain. SPF helps prevent sender address forgery.",
    category: "Email Authentication",
  },
  {
    term: "DKIM",
    definition:
      "DomainKeys Identified Mail — an email authentication method that uses digital signatures to verify that an email was not altered during transit and confirms the sender's domain.",
    category: "Email Authentication",
  },
  {
    term: "DMARC",
    definition:
      "Domain-based Message Authentication, Reporting & Conformance — a policy framework that tells receiving mail servers how to handle emails that fail SPF or DKIM checks. Policies include: none (monitor only), quarantine (send to spam), or reject (block the email).",
    category: "Email Authentication",
  },
  {
    term: "MX Record",
    definition:
      "Mail Exchange record — a DNS record that specifies the mail server responsible for receiving email on behalf of a domain.",
    category: "DNS",
  },
  {
    term: "PTR Record",
    definition:
      "Pointer record — a DNS record that maps an IP address to a domain name (reverse DNS lookup). Used to verify that a mail server's IP matches its claimed hostname.",
    category: "DNS",
  },
  {
    term: "DNS",
    definition:
      "Domain Name System — the phonebook of the internet, translating domain names (like example.com) into IP addresses. Email security relies heavily on DNS records for authentication.",
    category: "General",
  },
  {
    term: "Phishing",
    definition:
      "A cyberattack where attackers send fraudulent emails designed to trick recipients into revealing sensitive information, downloading malware, or taking harmful actions.",
    category: "Threats",
  },
  {
    term: "Spear Phishing",
    definition:
      "A targeted form of phishing aimed at a specific individual or organization, often using personalized information to appear legitimate and increase the chance of success.",
    category: "Threats",
  },
  {
    term: "Typosquatting",
    definition:
      "A technique where attackers register domain names that are slight misspellings of legitimate domains (e.g., go0gle.com instead of google.com) to trick users.",
    category: "Threats",
  },
  {
    term: "Homoglyph Attack",
    definition:
      "A technique using visually similar characters from different alphabets (e.g., replacing Latin 'a' with Cyrillic 'а') to create deceptive domain names or text.",
    category: "Threats",
  },
  {
    term: "Punycode",
    definition:
      "A encoding system that represents Unicode characters in ASCII domain names. Attackers can use this to create lookalike domains using non-Latin characters.",
    category: "Threats",
  },
  {
    term: "IOC",
    definition:
      "Indicator of Compromise — forensic evidence of a security breach, such as malicious IP addresses, domain names, file hashes, or URLs identified during analysis.",
    category: "General",
  },
  {
    term: "Threat Intelligence",
    definition:
      "Information about current and potential cyber threats, including malicious IPs, domains, and URLs, gathered from multiple security providers and databases.",
    category: "General",
  },
  {
    term: "VirusTotal",
    definition:
      "A threat intelligence service that analyzes files and URLs using multiple antivirus engines and security scanners to detect malware and malicious content.",
    category: "Providers",
  },
  {
    term: "AbuseIPDB",
    definition:
      "A threat intelligence database that tracks IP addresses associated with malicious activity, including spam, hacking attempts, and malware distribution.",
    category: "Providers",
  },
  {
    term: "AlienVault OTX",
    definition:
      "Open Threat Exchange — a collaborative threat intelligence platform where security researchers share threat data, IOCs, and attack patterns.",
    category: "Providers",
  },
  {
    term: "Risk Score",
    definition:
      "A numerical value (0-100) representing the overall threat level of an analyzed email. Higher scores indicate a higher likelihood of malicious intent.",
    category: "General",
  },
  {
    term: "Confidence Score",
    definition:
      "A measure (0.0-1.0) of how reliable the analysis results are, based on the amount and quality of data available for analysis.",
    category: "General",
  },
  {
    term: "Email Header",
    definition:
      "Metadata attached to every email containing routing information, timestamps, server details, and authentication results. Headers are crucial for forensic analysis.",
    category: "General",
  },
  {
    term: "Base64",
    definition:
      "An encoding method that converts binary data into ASCII text. Commonly used in email attachments and can be used by attackers to obfuscate malicious content.",
    category: "General",
  },
];

const categories = Array.from(new Set(glossary.map((e) => e.category)));

export function HelpHub() {
  const [activeCategory, setActiveCategory] = useState<string>("All");

  const filtered =
    activeCategory === "All"
      ? glossary
      : glossary.filter((e) => e.category === activeCategory);

  return (
    <Dialog>
      <DialogTrigger asChild>
        <Button variant="ghost" size="sm" className="gap-1.5">
          <BookOpen className="h-4 w-4" />
          <span className="text-xs">Help</span>
        </Button>
      </DialogTrigger>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Help & Glossary</DialogTitle>
        </DialogHeader>

        <div className="flex flex-wrap gap-1.5 mb-4">
          <button
            onClick={() => setActiveCategory("All")}
            className={cn(
              "rounded-full px-3 py-1 text-xs font-medium transition-colors",
              activeCategory === "All"
                ? "bg-primary text-primary-foreground"
                : "bg-secondary text-muted-foreground hover:bg-secondary/80",
            )}
          >
            All
          </button>
          {categories.map((cat) => (
            <button
              key={cat}
              onClick={() => setActiveCategory(cat)}
              className={cn(
                "rounded-full px-3 py-1 text-xs font-medium transition-colors",
                activeCategory === cat
                  ? "bg-primary text-primary-foreground"
                  : "bg-secondary text-muted-foreground hover:bg-secondary/80",
              )}
            >
              {cat}
            </button>
          ))}
        </div>

        <div className="space-y-3">
          {filtered.map((entry) => (
            <div
              key={entry.term}
              className="rounded-lg border border-border/50 p-3"
            >
              <div className="flex items-center gap-2 mb-1">
                <span className="text-sm font-semibold font-mono">
                  {entry.term}
                </span>
                <Badge variant="secondary" className="text-[10px]">
                  {entry.category}
                </Badge>
              </div>
              <p className="text-xs text-muted-foreground leading-relaxed">
                {entry.definition}
              </p>
            </div>
          ))}
        </div>
      </DialogContent>
    </Dialog>
  );
}
